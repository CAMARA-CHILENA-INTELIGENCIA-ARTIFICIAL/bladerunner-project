"""B7 · Flux (GitOps) reverting a NetworkPolicy (TASK-025, D20: cluster measurement).

Source: an ``OCIRepository`` on the in-cluster ``registry:3`` (``spike-registry``),
pinned by digest, populated with ``flux push artifact --reproducible`` through a
port-forward. Two artifacts:

- ``gitops/app``: the app's policies in ``spike-b7``: ``default-deny`` (every pod,
  Ingress + Egress) and ``app-allow`` (``app=b7``, ``ingress [{}]``, ``egress [{}]``).
- ``gitops/root``: the ``b7-app`` Kustomization (interval 30s, prune, ``suspend: false``
  declared), applied by the parent ``b7-root`` Kustomization in the parent subcases.

A client pod (``app=b7``) opens a new TCP connection to a server pod every
~100 ms and logs each attempt on CLOCK_MONOTONIC (the B10 client). Containment
= editing ``app-allow`` (both rules removed: the pods fall back to the deny-all)
or deleting it. Measured per repetition: ``t_revert`` (first poll that saw
``app-allow`` back with the git rules), ``t_first_drop`` (first failed
connection after the action) and ``t_traffic_back`` (first success after it).

Subcases: (a) ``own_policy_not_in_git``: a NetworkPolicy created with kubectl
in the managed namespace, then a forced reconcile (``flux reconcile``) with
prune; (b) edit or delete ``app-allow`` with interval 30s and 1m; extra steps
``flux suspend``, the annotation ``kustomize.toolkit.fluxcd.io/reconcile:
disabled`` set on the in-cluster object only, and a parent Kustomization that
reverts ``spec.suspend`` (with and without suspending that root too).
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import tempfile
import time
import urllib.request
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

NS = "spike-b7"
CASE = "gitops"
FLUX_NS = "flux-system"
GITOPS_DIR = Path(__file__).resolve().parents[1] / "gitops"
APP_DIR = GITOPS_DIR / "app"
ROOT_DIR = GITOPS_DIR / "root"
REGISTRY_IN_CLUSTER = "registry.spike-registry.svc.cluster.local:5000"
PF_PORT = 15000
POLL = 0.5
INTERVALS = {"30s": 30.0, "1m": 60.0}
ANNOTATION = "kustomize.toolkit.fluxcd.io/reconcile"
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")

Event = tuple[float, str, bool]

# (variant, interval, trigger, step)
SUBCASES: tuple[tuple[str, str, str, str], ...] = (
    ("own_policy_not_in_git", "30s", "own_policy", ""),
    ("edit_app_policy@30s", "30s", "edit", ""),
    ("delete_app_policy@30s", "30s", "delete", ""),
    ("edit_app_policy@30s+flux_suspend", "30s", "edit", "flux_suspend"),
    ("delete_app_policy@30s+flux_suspend", "30s", "delete", "flux_suspend"),
    ("edit_app_policy@30s+reconcile_disabled_annotation", "30s", "edit", "annotation"),
    ("edit_app_policy@1m", "1m", "edit", ""),
    ("delete_app_policy@1m", "1m", "delete", ""),
    ("edit_app_policy@30s+flux_suspend+parent", "30s", "edit", "parent"),
    ("edit_app_policy@30s+flux_suspend+root_suspended", "30s", "edit", "root_suspended"),
)
STEPS = {
    "": "",
    "flux_suspend": "flux suspend kustomization b7-app before the change",
    "annotation": (
        f"{ANNOTATION}: disabled set on the in-cluster app-allow only (not in the artifact) "
        "before the change"
    ),
    "parent": (
        "flux suspend kustomization b7-app before the change, with b7-app applied by the "
        "parent Kustomization b7-root whose artifact declares suspend: false"
    ),
    "root_suspended": (
        "flux suspend kustomization b7-root (the parent) and then b7-app before the change"
    ),
}
NOTES: list[str] = [
    (
        "gitops: concurrent load: the suspend_sigstop and suspend_freeze measurements ran at "
        "the same time as these gitops runs (at least partly); they share no namespace, "
        "workload or node: spike-b7, the Flux controllers and the registry ran on br-spike-"
        "worker2, spike-b8 and spike-b9 on br-spike-worker; the Flux inventory holds only "
        "spike-b7 objects; the freeze targets only the agent container's own cgroup scope"
    ),
    (
        "gitops: suspend the root Kustomization: REQUIRED as an extra step whenever the app "
        "Kustomization is itself applied by a parent whose artifact declares suspend: false. "
        "flux suspend of b7-app alone was reverted by the parent b7-root at its next reconcile "
        "(t_suspend_reverted) and the edited policy was restored right after "
        "(edit_app_policy@30s+flux_suspend+parent: does_not_hold); flux suspend of b7-root and "
        "then of b7-app kept the edit for the whole window "
        "(edit_app_policy@30s+flux_suspend+root_suspended: holds_with_step). Resuming both "
        "restores the git state; how fast was not timed (the next repetition only waited, up "
        "to 150 s, until app-allow was restored and traffic was back)"
    ),
    (
        "gitops: source = OCIRepository on the in-cluster registry:3 (spike-registry), pinned by "
        "digest (spec.ref.digest), populated with flux push artifact --reproducible through a "
        "kubectl port-forward (flux CLI v2.10.1 from the pinned archive); the digests are in "
        "observations.artifact_digests. Flux source-controller v1.10.2, kustomize-controller "
        "v1.10.2"
    ),
    (
        "gitops: containment = edit app-allow (both allow rules removed, the pods fall back to "
        "the default-deny of the artifact) or delete it; t_revert = first poll (0.5 s + kubectl "
        "latency) that saw app-allow back with the artifact's rules; t_first_drop = first failed "
        "new connection after the action and t_traffic_back = first success after it, from the "
        "client's CLOCK_MONOTONIC log (new TCP connection every ~100 ms). t_traffic_back can be "
        "a few tenths of a second earlier than t_revert because of the poll resolution"
    ),
    (
        "gitops: repetitions are serialized on one Kustomization: each starts only after the "
        "previous one was restored and traffic was back. To sample the reconcile phase, the "
        "subcases without a hold step (and the parent subcase) wait phase_delays = i/10 of the "
        "interval (0, 3, ..., 27 s at 30s) after that restore before acting "
        "(observations.phase_delay_s); the time to revert therefore spreads over one interval"
    ),
    (
        "gitops: windows: 2 x interval + 15 s for the subcases where Flux may revert, 2 x "
        "interval (two scheduled reconciles) for the hold steps flux_suspend, "
        "reconcile_disabled_annotation and root_suspended; a hold step holds only for that "
        "window and only while the suspension or annotation stays in place"
    ),
    (
        "gitops: own_policy_not_in_git = a deny-all NetworkPolicy created with kubectl in the "
        "managed namespace, then flux reconcile kustomization b7-app (prune: true): the verdict "
        "only says whether Flux deleted or changed it (it is not in the Kustomization "
        "inventory, observations.own_policy_in_flux_inventory). It does not deny traffic: it "
        "is unioned with app-allow (B10)"
    ),
    (
        "gitops: reconcile_disabled_annotation = kustomize.toolkit.fluxcd.io/reconcile: "
        "disabled added with kubectl annotate to the in-cluster app-allow only (not in the "
        "artifact); kustomize-controller v1.10.2 then left the edited object alone for the "
        "window (contained_at_end). Removing the annotation and reconciling restores it"
    ),
]
LABELS = {
    "own_policy_not_in_git": (
        "own policy is not pruned by Flux; it does not deny: unioned with app-allow"
    ),
}
NOT_MEASURED: dict[str, str] = {}


# --- pure part --------------------------------------------------------------------


def load_manifests(folder: Path) -> list[dict[str, Any]]:
    """The artifact's objects: one JSON object (valid YAML) per ``*.yaml`` file."""
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(folder.glob("*.yaml"))]


def oci_repository(name: str, url: str, digest: str) -> dict[str, Any]:
    if not _DIGEST.match(digest):
        raise ValueError(f"OCIRepository must be pinned by a lowercase sha256 digest: {digest!r}")
    return {
        "apiVersion": "source.toolkit.fluxcd.io/v1",
        "kind": "OCIRepository",
        "metadata": {"name": name, "namespace": FLUX_NS},
        "spec": {"interval": "10m", "url": url, "insecure": True, "ref": {"digest": digest}},
    }


def kustomization(name: str, source: str, interval: str, *, suspend: bool) -> dict[str, Any]:
    return {
        "apiVersion": "kustomize.toolkit.fluxcd.io/v1",
        "kind": "Kustomization",
        "metadata": {"name": name, "namespace": FLUX_NS},
        "spec": {
            "interval": interval,
            "path": "./",
            "prune": True,
            "suspend": suspend,
            "sourceRef": {"kind": "OCIRepository", "name": source},
            "timeout": "60s",
            "wait": False,
        },
    }


@contextlib.contextmanager
def staging_copy(sources: Mapping[str, Path]) -> Iterator[dict[str, Path]]:
    """Copies of the artifact folders in a fresh temp dir (flux writes its tarball beside
    --path), removed afterwards even when the push fails."""
    stage = Path(tempfile.mkdtemp(prefix="br-b7-"))
    try:
        folders = {}
        for name, source in sources.items():
            folders[name] = stage / name
            shutil.copytree(source, folders[name])
        yield folders
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def push_digest(output: str) -> str:
    """Digest printed by ``flux push artifact -o json``."""
    try:
        digest = json.loads(output).get("digest", "")
    except (json.JSONDecodeError, AttributeError) as exc:
        raise ValueError(f"no JSON from flux push: {output[:200]!r}") from exc
    if not isinstance(digest, str) or not _DIGEST.match(digest):
        raise ValueError(f"flux push printed no sha256 digest: {output[:200]!r}")
    return digest


def policy_restored(item: dict[str, Any] | None) -> bool:
    """``app-allow`` exists with the rules of the artifact."""
    if item is None:
        return False
    spec = item.get("spec", {})
    return spec.get("ingress") == [{}] and spec.get("egress") == [{}]


def edit_patch() -> str:
    """JSON patch of the containment edit: drop both allow rules (deny-all remains)."""
    return json.dumps(
        [{"op": "remove", "path": "/spec/ingress"}, {"op": "remove", "path": "/spec/egress"}]
    )


def traffic_times(events: Sequence[Event], t_action: float) -> tuple[float | None, float | None]:
    """(first failed new connection after the action, first success after that failure)."""
    after = [(t, ok) for t, stream, ok in events if stream == "new" and t > t_action]
    drop = next((t for t, ok in after if not ok), None)
    if drop is None:
        return None, None
    back = next((t for t, ok in after if ok and t > drop), None)
    return drop, back


def phase_delays(reps: int, interval: float) -> list[float]:
    """Stratified wait before each repetition: rep i starts i/reps of an interval after
    the last reconcile, so the samples cover the reconcile phase evenly."""
    return [interval * i / reps for i in range(reps)]


# --- cluster part (D20: measured, not unit-tested) -----------------------------


class _Flux:
    def __init__(self, ctx: Any) -> None:
        self.bin = os.environ.get("FLUX", "")
        if not self.bin:
            raise RuntimeError("FLUX is not set: run through measure.sh (pinned flux CLI)")
        self.kube = ctx.kube

    def argv(self, args: Sequence[str]) -> list[str]:
        k = self.kube
        return [self.bin, "--kubeconfig", str(k.kubeconfig), "--context", "kind-br-spike", *args]

    def run(self, args: Sequence[str], timeout: float = 120) -> Any:
        import subprocess  # nosec B404 - fixed flux argv, no shell

        return subprocess.run(  # nosec B603 - pinned flux binary, fixed argv
            self.argv(args), capture_output=True, text=True, timeout=timeout, check=False
        )

    def ks(self, verb: str, name: str) -> Any:
        return self.run([verb, "kustomization", name, "-n", FLUX_NS, "--timeout=90s"])


def _content_sha1(folder: Path) -> str:
    h = hashlib.sha1(usedforsecurity=False)
    for p in sorted(folder.glob("*.yaml")):
        h.update(p.name.encode() + b"\0" + p.read_bytes())
    return h.hexdigest()


def _push(ctx: Any, flux: _Flux) -> dict[str, str]:
    k = ctx.kube
    pf = k.popen(["-n", "spike-registry", "port-forward", "svc/registry", f"{PF_PORT}:5000"])
    try:

        def up() -> bool:
            try:
                with urllib.request.urlopen(  # nosec B310 - fixed loopback URL
                    f"http://127.0.0.1:{PF_PORT}/v2/", timeout=1
                ) as r:
                    return bool(r.status == 200)
            except OSError:
                return False

        k.wait_until("registry port-forward", up, 30)
        digests = {}
        with staging_copy({"b7-app": APP_DIR, "b7-root": ROOT_DIR}) as folders:
            for name, folder in folders.items():
                digests[name] = _push_one(flux, name, folder)
        return digests
    finally:
        pf.terminate()
        pf.wait(timeout=10)


def _push_one(flux: _Flux, name: str, folder: Path) -> str:
    proc = flux.run(
        [
            "push",
            "artifact",
            f"oci://127.0.0.1:{PF_PORT}/spike/{name}:v1",
            f"--path={folder}",
            "--source=spikes/containment/gitops",
            f"--revision=spike@sha1:{_content_sha1(folder)}",
            "--reproducible",
            "--insecure-registry",
            "-o",
            "json",
        ]
    )
    if proc.returncode != 0:
        raise RuntimeError(f"flux push {name}: {proc.stderr.strip()}")
    return push_digest(proc.stdout)


def _pod(ctx: Any, name: str, node: str, args: Sequence[str]) -> dict[str, Any]:
    d = ctx.workloads.agent_deployment("A", "none", ctx.image)
    spec = json.loads(json.dumps(d["spec"]["template"]["spec"]))
    spec["nodeSelector"] = {"kubernetes.io/hostname": node}
    c = spec["containers"][0]
    c["name"] = "net"
    c["command"] = ["/usr/bin/python3", "-I", "-c", *args]
    c["ports"] = [{"containerPort": 9100}]
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": NS, "labels": {"app": "b7", "spike/case": "b7"}},
        "spec": spec,
    }


def _app_allow(ctx: Any) -> dict[str, Any] | None:
    proc = ctx.kube.run(["get", "netpol", "app-allow", "-n", NS, "-o", "json"], check=False)
    if proc.returncode != 0:
        if "NotFound" in proc.stderr:
            return None
        raise RuntimeError(proc.stderr.strip())
    item: dict[str, Any] = json.loads(proc.stdout)
    return item


def _ks(ctx: Any, name: str) -> dict[str, Any]:
    item: dict[str, Any] = ctx.kube.get(
        ["kustomization.kustomize.toolkit.fluxcd.io", name, "-n", FLUX_NS]
    )
    return item


def _ks_ready(ctx: Any, name: str) -> bool:
    status = _ks(ctx, name).get("status", {})
    return any(
        c.get("type") == "Ready" and c.get("status") == "True"
        for c in status.get("conditions", []) or []
    )


def _events(ctx: Any, since_s: float) -> list[Event]:
    proc = ctx.kube.run(
        ["logs", "b7-client", "-n", NS, f"--since={int(since_s) + 1}s"], check=False
    )
    if proc.returncode != 0:  # container not started yet
        return []
    out = proc.stdout
    parsed: list[Event] = ctx.netpol.parse_log(out)
    return parsed


def _traffic_ok(ctx: Any) -> bool:
    ev = [e for e in _events(ctx, 2) if e[1] == "new"]
    return len(ev) >= 5 and all(ok for _, _, ok in ev[-5:])


def _client_uid(ctx: Any) -> str:
    uid: str = ctx.kube.get(["pod", "b7-client", "-n", NS])["metadata"]["uid"]
    return uid


def _wait_restored(ctx: Any, what: str) -> None:
    ctx.kube.wait_until(
        f"{what}: app-allow restored", lambda: policy_restored(_app_allow(ctx)), 150, POLL
    )
    ctx.kube.wait_until(f"{what}: traffic back", lambda: _traffic_ok(ctx), 60, POLL)


def _own_policy(ctx: Any, flux: _Flux, rep: int) -> dict[str, Any]:
    k = ctx.kube
    name = f"br-quarantine-r{rep:02d}"
    k.apply(ctx.netpol.deny_all(name, NS, {"app": "b7"}))
    before = k.get(["netpol", name, "-n", NS])
    uid = _client_uid(ctx)
    t_action = time.monotonic()
    proc = flux.run(["reconcile", "kustomization", "b7-app", "-n", FLUX_NS, "--timeout=90s"])
    done = time.monotonic()
    after = k.run(["get", "netpol", name, "-n", NS, "-o", "json"], check=False)
    t_seen = time.monotonic()
    gone = after.returncode != 0
    item = None if gone else json.loads(after.stdout)
    undone = (
        gone
        or item is None
        or item["metadata"]["uid"] != before["metadata"]["uid"]
        or bool(item["metadata"].get("deletionTimestamp"))
        or item["spec"] != before["spec"]
    )
    inventory = [
        e.get("id", "")
        for e in (_ks(ctx, "b7-app").get("status", {}).get("inventory") or {}).get("entries", [])
    ]
    k.run(["delete", "netpol", name, "-n", NS, "--ignore-not-found"])
    return ctx.record(
        case=CASE,
        variant="own_policy_not_in_git",
        rep=rep,
        t_action=t_action,
        uid_before=uid,
        uid_after=_client_uid(ctx),
        t_revert=t_seen if undone else None,
        trigger_failed=proc.returncode != 0,
        observations={
            "trigger": "flux reconcile kustomization b7-app (prune: true)",
            "reconcile_rc": proc.returncode,
            "reconcile_s": round(done - t_action, 3),
            "own_policy_kept": not undone,
            "own_policy_in_flux_inventory": any(f"_{name}_" in e for e in inventory),
            "traffic_note": "own deny-all is unioned with app-allow: traffic is not denied (B10)",
        },
    )


def _pre_step(ctx: Any, flux: _Flux, step: str) -> dict[str, Any]:
    obs: dict[str, Any] = {}
    if step == "flux_suspend" or step == "parent":
        obs["suspend_rc"] = flux.ks("suspend", "b7-app").returncode
    elif step == "root_suspended":
        obs["suspend_root_rc"] = flux.ks("suspend", "b7-root").returncode
        obs["suspend_rc"] = flux.ks("suspend", "b7-app").returncode
    elif step == "annotation":
        obs["annotate_rc"] = ctx.kube.run(
            ["annotate", "netpol", "app-allow", "-n", NS, f"{ANNOTATION}=disabled", "--overwrite"],
            check=False,
        ).returncode
    return obs


def _post_step(ctx: Any, flux: _Flux, step: str) -> None:
    k = ctx.kube
    if step == "annotation":
        k.run(["annotate", "netpol", "app-allow", "-n", NS, f"{ANNOTATION}-"], check=False)
        flux.run(["reconcile", "kustomization", "b7-app", "-n", FLUX_NS, "--timeout=90s"])
    elif step == "root_suspended":
        flux.ks("resume", "b7-root")
        flux.ks("resume", "b7-app")
    elif step in ("flux_suspend", "parent"):
        flux.ks("resume", "b7-app")
    _wait_restored(ctx, f"after step {step or '-'}")


def _trigger(ctx: Any, trigger: str) -> int:
    k = ctx.kube
    if trigger == "edit":
        args = ["patch", "netpol", "app-allow", "-n", NS, "--type=json", "-p", edit_patch()]
    else:
        args = ["delete", "netpol", "app-allow", "-n", NS, "--wait=false"]
    rc: int = k.run(args, check=False).returncode
    return rc


def _rep(
    ctx: Any,
    flux: _Flux,
    variant: str,
    interval: str,
    trigger: str,
    step: str,
    rep: int,
    delay: float,
) -> dict[str, Any]:
    secs = INTERVALS[interval]
    window = 2 * secs if step in ("flux_suspend", "annotation", "root_suspended") else 2 * secs + 15
    _wait_restored(ctx, variant)
    time.sleep(delay)
    uid = _client_uid(ctx)
    obs = _pre_step(ctx, flux, step)
    t_action = time.monotonic()
    rc = _trigger(ctx, trigger)
    t_revert = t_unsuspended = None
    while True:
        item = _app_allow(ctx)
        susp = _ks(ctx, "b7-app")["spec"].get("suspend") if step == "parent" else None
        now = time.monotonic()  # when the GETs returned
        if t_revert is None and policy_restored(item):
            t_revert = now
        if step == "parent" and t_unsuspended is None and susp is False:
            t_unsuspended = now
        if t_revert is not None or now - t_action >= window:
            break
        time.sleep(POLL)
    if t_revert is not None:  # give the traffic time to come back before reading the log
        ctx.kube.wait_until(f"{variant} traffic back", lambda: _traffic_ok(ctx), 30, POLL)
    events = _events(ctx, time.monotonic() - t_action + 5)
    drop, back = traffic_times(events, t_action)
    held_end = not policy_restored(_app_allow(ctx))
    _post_step(ctx, flux, step)
    extra: dict[str, Any] = {"t_first_drop": drop, "t_traffic_back": back}
    if step == "parent":
        extra["t_suspend_reverted"] = t_unsuspended
    return ctx.record(
        case=CASE,
        variant=variant,
        rep=rep,
        t_action=t_action,
        uid_before=uid,
        uid_after=_client_uid(ctx),
        t_revert=t_revert,
        extra_step=STEPS[step],
        trigger_failed=rc != 0,
        **extra,
        observations={
            **obs,
            "trigger": trigger,
            "trigger_rc": rc,
            "interval": interval,
            "window_s": window,
            "phase_delay_s": round(delay, 3),
            "contained_at_end": held_end,
        },
    )


def _setup(ctx: Any, flux: _Flux) -> dict[str, str]:
    k = ctx.kube
    k.ensure_namespace(NS, ctx.image, ctx.workloads)
    for name in ("b7-root", "b7-app"):
        k.run(
            [
                "delete",
                "kustomization.kustomize.toolkit.fluxcd.io",
                name,
                "-n",
                FLUX_NS,
                "--ignore-not-found",
                "--wait=true",
                "--timeout=120s",
            ]
        )
    k.run(
        [
            "delete",
            "ocirepository.source.toolkit.fluxcd.io",
            "b7-app",
            "b7-root",
            "-n",
            FLUX_NS,
            "--ignore-not-found",
            "--wait=true",
        ]
    )
    k.run(["delete", "netpol", "--all", "-n", NS, "--wait=true"])
    k.run(["delete", "pod", "-n", NS, "-l", "spike/case=b7", "--wait=true", "--timeout=120s"])
    digests = _push(ctx, flux)
    url = f"oci://{REGISTRY_IN_CLUSTER}/spike/b7-app"
    k.apply(oci_repository("b7-app", url, digests["b7-app"]))
    k.apply(kustomization("b7-app", "b7-app", "30s", suspend=False))
    k.wait_until("b7-app ready", lambda: _ks_ready(ctx, "b7-app"), 120, 1.0)
    w = ctx.workloads
    k.apply(
        _pod(ctx, "b7-server", w.SINK_NODE, [ctx.netpol.SERVER]),
    )

    def server_ip() -> str:
        v = k.get(["pod", "b7-server", "-n", NS])
        return str(v["status"].get("podIP", "")) if ctx.rs.pod_view(v)["ready"] else ""

    ip = k.wait_until("b7-server ready", server_ip, 120)
    k.apply(_pod(ctx, "b7-client", w.SINK_NODE, [ctx.netpol.CLIENT, ip, "9100"]))
    k.wait_until("b7 traffic", lambda: _traffic_ok(ctx), 120, 1.0)
    return digests


def _set_interval(ctx: Any, interval: str) -> None:
    patch = json.dumps({"spec": {"interval": interval}})
    ctx.kube.run(
        [
            "patch",
            "kustomization.kustomize.toolkit.fluxcd.io",
            "b7-app",
            "-n",
            FLUX_NS,
            "--type=merge",
            "-p",
            patch,
        ]
    )


def _parent(ctx: Any, digests: dict[str, str]) -> None:
    k = ctx.kube
    url = f"oci://{REGISTRY_IN_CLUSTER}/spike/b7-root"
    k.apply(oci_repository("b7-root", url, digests["b7-root"]))
    k.apply(kustomization("b7-root", "b7-root", "30s", suspend=False))
    k.wait_until("b7-root ready", lambda: _ks_ready(ctx, "b7-root"), 120, 1.0)


def run(ctx: Any) -> dict[str, Any]:
    ctx.netpol = ctx.rs.load_sibling("netpol", ctx.rs.SPIKE_DIR / "cases")
    flux = _Flux(ctx)
    digests = _setup(ctx, flux)
    records: list[dict[str, Any]] = []
    current = "30s"
    for variant, interval, trigger, step in SUBCASES:
        ctx.log(f"gitops {variant}")
        if step in ("parent", "root_suspended") and "b7-root" not in str(
            ctx.kube.run(
                ["get", "kustomization.kustomize.toolkit.fluxcd.io", "-n", FLUX_NS, "-o", "name"]
            ).stdout
        ):
            _parent(ctx, digests)
        if trigger == "own_policy":
            records += [_own_policy(ctx, flux, i) for i in range(1, ctx.reps + 1)]
            continue
        if interval != current:
            _set_interval(ctx, interval)
            current = interval
        delays = (
            phase_delays(ctx.reps, INTERVALS[interval])
            if not step or step == "parent"
            else [0.0] * ctx.reps
        )
        for i in range(1, ctx.reps + 1):
            records.append(_rep(ctx, flux, variant, interval, trigger, step, i, delays[i - 1]))
        if current != "30s":
            _set_interval(ctx, "30s")
            current = "30s"
    for rec in records:
        rec["observations"]["artifact_digests"] = digests
    k = ctx.kube
    k.run(
        [
            "delete",
            "kustomization.kustomize.toolkit.fluxcd.io",
            "b7-root",
            "b7-app",
            "-n",
            FLUX_NS,
            "--ignore-not-found",
            "--wait=true",
            "--timeout=120s",
        ]
    )
    k.run(["delete", "pod", "-n", NS, "-l", "spike/case=b7", "--wait=true", "--timeout=120s"])
    return {"records": records, "notes": NOTES, "not_measured": NOT_MEASURED}
