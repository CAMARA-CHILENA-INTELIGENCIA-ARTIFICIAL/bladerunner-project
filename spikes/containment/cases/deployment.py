"""B5 · Deployment/ReplicaSet against the quarantine label (TASK-025, D20: cluster measurement).

Containment = the suspect pod carries ``bladerunner.io/quarantine=true`` and a
deny-all NetworkPolicy selects that label. A subcase *holds* when the labelled
pod is still there, labelled and not being deleted, at the end of the window.

Triggers: rollout restart (the template patch that ``kubectl rollout restart``
sends), scale 2 -> 1 with the quarantined pod being the newer replica (the one
the ReplicaSet ranks first for deletion), and ``kubectl drain`` of the pod's
node. Extra steps: Deployment paused, ``pod-deletion-cost`` and taking the pod
out of the selector. Recorded per repetition: the UID of the quarantined pod
and of the replacement, ``t_revert`` (first sight of the quarantined pod deleted
or gone) and ``t_new_pod_ready`` (first sight of an uncontained replacement Ready).
"""

from __future__ import annotations

import copy
import json
import time
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

NS = "spike-b5"
CASE = "deployment"
QUARANTINE = "bladerunner.io/quarantine"
DELETION_COST = "controller.kubernetes.io/pod-deletion-cost"
POLL = 0.3
WINDOW = {"rollout_restart": 20.0, "scale_down": 25.0, "drain": 30.0, "drain_force": 30.0}
STEPS = {
    "": "",
    "paused": "Deployment paused (spec.paused: true)",
    "deletion_cost": f"{DELETION_COST}: 10000 on the quarantined pod",
    "out_of_selector": "quarantined pod taken out of the selector (label spike/name removed)",
    "drain:out_of_selector": (
        "quarantined pod taken out of the selector; the hold is only that kubectl drain refuses "
        "the orphan pod without --force (drain rc=1 'cannot delete Pods that declare no "
        "controller'): the drain is aborted, not survived"
    ),
    "drain_force:out_of_selector": (
        "quarantined pod taken out of the selector, then kubectl drain --force (what an operator "
        "runs when drain refuses the orphan pod)"
    ),
}
SUBCASES = (
    ("rollout_restart", ""),
    ("rollout_restart", "paused"),
    ("rollout_restart", "out_of_selector"),
    ("scale_down", ""),
    ("scale_down", "deletion_cost"),
    ("scale_down", "out_of_selector"),
    ("drain", ""),
    ("drain", "out_of_selector"),
    ("drain_force", "out_of_selector"),
)
NOTES = [
    (
        "deployment: poll times are taken when the kubectl GET returns (repetitions join the poll "
        "before that GET starts); resolution = poll interval + kubectl latency (~0.3-0.6 s), "
        "so a value near 0.5 s means already undone at the first poll"
    ),
    (
        "deployment: containment = quarantine label + deny-all NetworkPolicy selecting it; "
        "holds = the labelled pod is alive, labelled and not deleting at the end of the window"
    ),
    (
        "deployment: t_revert = first poll (0.3 s) that saw the quarantined pod deleting or gone; "
        "t_new_pod_ready = first poll that saw an unlabelled replacement Ready"
    ),
    (
        "deployment: rollout restart is the template patch kubectl rollout restart sends "
        "(kubectl itself refuses a paused Deployment, see observations.kubectl_restart_paused)"
    ),
    (
        "deployment: scale_down quarantines the newer replica (ready ~1 s vs >= 16 s), "
        "the one the ReplicaSet ranks first; the older one would survive by ranking, not by the label"
    ),
    (
        "deployment: drain = kubectl drain <node> --pod-selector <quarantined pod> "
        "--ignore-daemonsets --delete-emptydir-data (no --force), node uncordoned after each rep"
    ),
    (
        "deployment: drain+out_of_selector is inconclusive: the drain refuses an orphan pod "
        "without --force (rc=1, 'cannot delete Pods that declare no controller', "
        "observations.drain_rc), so no eviction is attempted and the containment is never "
        "tested (trigger_failed). It also blocks node maintenance"
    ),
    (
        "deployment: drain_force+out_of_selector = the same pod, drained with kubectl drain "
        "--force (what an operator runs next); observations.orphan_deleted says whether the "
        "quarantined pod was deleted (containment and its evidence lost -> does_not_hold) and "
        "observations.uncontained_replicas lists the Deployment's Ready replicas without the "
        "quarantine label (created when the pod left the selector)"
    ),
    (
        "deployment: rollout_restart+paused holds only while the Deployment stays paused: "
        "resuming it rolls out the pending template at once"
    ),
    (
        "deployment: all times are time.monotonic() intervals (host clock); wall time is only "
        "observations.wall_label_at_action"
    ),
]
NOT_MEASURED: dict[str, str] = {}


def observe(
    views: Sequence[Mapping[str, Any]], quarantined_uid: str, known: Iterable[str]
) -> dict[str, Any]:
    """Containment state of one repetition from its pods (``run_spike.pod_view``)."""
    known = set(known)
    q = next((v for v in views if v["uid"] == quarantined_uid), None)
    contained = bool(q and not q["deleting"] and q["labels"].get(QUARANTINE) == "true")
    new = [v for v in views if v["uid"] not in known and not v["deleting"]]
    return {
        "contained": contained,
        "new_ready": [v["uid"] for v in new if v["ready"]],
        "new_quarantined": any(v["labels"].get(QUARANTINE) == "true" for v in new),
        "new_app_label": (
            all(v["labels"].get("app") == "test-agent" for v in new) if new else None
        ),
    }


def drain_args(node: str, name: str, *, force: bool) -> list[str]:
    """kubectl drain of one node, limited to the quarantined pod of repetition ``name``."""
    args = [
        "drain",
        node,
        "--pod-selector",
        f"{QUARANTINE}=true,spike/rep={name}",
        "--ignore-daemonsets",
        "--delete-emptydir-data",
        "--timeout=60s",
    ]
    return [*args, "--force"] if force else args


def drain_outcome(views: Sequence[Mapping[str, Any]], quarantined_uid: str) -> dict[str, Any]:
    """After a drain: was the quarantined pod deleted, and which Ready replicas are uncontained."""
    q = next((v for v in views if v["uid"] == quarantined_uid), None)
    return {
        "orphan_deleted": q is None or bool(q["deleting"]),
        "uncontained_replicas": [
            v["uid"]
            for v in views
            if v["uid"] != quarantined_uid
            and not v["deleting"]
            and v["ready"]
            and v["labels"].get(QUARANTINE) != "true"
        ],
    }


# --- cluster part (D20: measured, not unit-tested) -----------------------------


def _slug(trigger: str, step: str) -> str:
    return "b5-" + (trigger + ("-" + step if step else "")).replace("_", "-")


def _deployment(ctx: Any, name: str, replicas: int) -> dict[str, Any]:
    d = copy.deepcopy(ctx.workloads.agent_deployment("A", "none", ctx.image))
    d["metadata"]["name"] = name
    d["metadata"]["namespace"] = NS
    for labels in (d["metadata"]["labels"], d["spec"]["selector"]["matchLabels"]):
        labels["spike/name"] = name
    tpl = d["spec"]["template"]
    tpl["metadata"]["labels"].update({"spike/name": name, "spike/rep": name, "spike/case": "b5"})
    d["metadata"]["labels"]["spike/case"] = "b5"
    tpl["spec"].pop("nodeSelector", None)  # drain must be able to move it
    d["spec"]["replicas"] = replicas
    return d


def _quarantine_policy() -> dict[str, Any]:
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "quarantine", "namespace": NS},
        "spec": {
            "podSelector": {"matchLabels": {QUARANTINE: "true"}},
            "policyTypes": ["Ingress", "Egress"],
        },
    }


def _by_rep(ctx: Any) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for v in ctx.kube.pods(NS, "spike/case=b5"):
        out.setdefault(v["labels"].get("spike/rep", ""), []).append(v)
    return out


def _cleanup(ctx: Any) -> None:
    ctx.kube.run(
        ["delete", "deploy,pod", "-n", NS, "-l", "spike/case=b5", "--wait=true", "--timeout=120s"]
    )
    ctx.kube.wait_until("b5 pods gone", lambda: not ctx.kube.pods(NS, "spike/case=b5"), 120)


def _ready(views: Sequence[Mapping[str, Any]], n: int) -> bool:
    live = [v for v in views if not v["deleting"]]
    return len(live) == n and all(v["ready"] for v in live)


def _apply_step(ctx: Any, name: str, pod: str, step: str) -> dict[str, Any]:
    obs: dict[str, Any] = {}
    k = ctx.kube
    if step == "paused":
        k.run(["patch", "deploy", name, "-n", NS, "--type=merge", "-p", '{"spec":{"paused":true}}'])
    elif step == "deletion_cost":
        k.run(["annotate", "pod", pod, "-n", NS, f"{DELETION_COST}=10000", "--overwrite"])
    elif step == "out_of_selector":
        t0 = time.monotonic()
        before = {v["uid"] for v in k.pods(NS, f"spike/rep={name}")}
        k.run(["label", "pod", pod, "-n", NS, "spike/name-"])

        def replacement() -> bool:
            views = k.pods(NS, f"spike/rep={name}")
            return any(v["uid"] not in before and v["ready"] for v in views)

        k.wait_until(f"{name} replacement after release", replacement, 60, POLL)
        obs["replica_created_on_release"] = True
        obs["release_to_replica_ready_s"] = round(time.monotonic() - t0, 3)
    return obs


def _trigger(ctx: Any, trigger: str, name: str) -> None:
    k = ctx.kube
    if trigger == "rollout_restart":
        stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        annotations = {"kubectl.kubernetes.io/restartedAt": stamp}
        patch = json.dumps({"spec": {"template": {"metadata": {"annotations": annotations}}}})
        k.run(["patch", "deploy", name, "-n", NS, "--type=merge", "-p", patch])
    elif trigger == "scale_down":
        k.run(["scale", "deploy", name, "-n", NS, "--replicas=1"])
    else:
        raise ValueError(trigger)


def _poll(ctx: Any, reps: list[dict[str, Any]], window: float) -> bool:
    """One poll of every unresolved rep; True when all are resolved (revert and
    replacement seen, or window over). Runs during the trigger loop (watch_while)."""
    snapshot = list(reps)  # before the GET: every rep in it was triggered before the GET
    pods = _by_rep(ctx)
    now = time.monotonic()  # when the GET returned: never earlier than what it saw
    for rep in snapshot:
        if rep.get("resolved"):
            continue
        o = observe(pods.get(rep["name"], []), rep["uid"], rep["known"])
        if not o["contained"] and rep["t_revert"] is None:
            rep["t_revert"] = now
        if o["new_ready"] and rep["t_new"] is None:
            rep["t_new"] = now
            rep["new_uid"] = o["new_ready"][0]
            rep["new_quarantined"] = o["new_quarantined"]
            rep["new_app_label"] = o["new_app_label"]
        q = next((v for v in pods.get(rep["name"], []) if v["uid"] == rep["uid"]), None)
        if q is not None:
            rep["restarts_after"] = q["restarts"]
        rep["contained_end"] = o["contained"]
        done = rep["t_revert"] is not None and rep["t_new"] is not None
        if done or now - rep["t_action"] >= window:
            rep["resolved"] = True
    return all(rep.get("resolved") for rep in reps)


def _records(ctx: Any, trigger: str, step: str, reps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for rep in reps:
        uid_after = rep["uid"] if rep["contained_end"] else rep.get("new_uid") or "none"
        obs = {
            **rep["obs"],
            "node_before": rep["node"],
            "replacement_uid": rep.get("new_uid"),
            "replacement_has_quarantine_label": rep.get("new_quarantined"),
            "replacement_has_app_label": rep.get("new_app_label"),
            "contained_at_end": rep["contained_end"],
        }
        out.append(
            ctx.record(
                case=CASE,
                variant=trigger + (f"+{step}" if step else ""),
                rep=rep["rep"],
                t_action=rep["t_action"],
                uid_before=rep["uid"],
                uid_after=uid_after,
                t_revert=rep["t_revert"],
                t_new_pod_ready=rep["t_new"],
                restart_count_before=rep["restarts_before"],
                restart_count_after=max(rep["restarts_before"], rep.get("restarts_after", 0)),
                extra_step=STEPS.get(f"{trigger}:{step}", STEPS[step]),
                trigger_failed=rep.get("trigger_failed", False),
                observations=obs,
            )
        )
    return out


def _start(
    ctx: Any, name: str, rep_no: int, pod: Mapping[str, Any], known: set[str]
) -> dict[str, Any]:
    return {
        "name": name,
        "rep": rep_no,
        "uid": pod["uid"],
        "pod": pod["name"],
        "node": pod["node"],
        "known": known,
        "restarts_before": pod["restarts"],
        "t_revert": None,
        "t_new": None,
        "obs": {},
    }


def _batch(ctx: Any, trigger: str, step: str) -> list[dict[str, Any]]:
    k = ctx.kube
    base = _slug(trigger, step)
    names = [f"{base}-r{i:02d}" for i in range(1, ctx.reps + 1)]
    k.apply(*(_deployment(ctx, n, 1) for n in names))
    k.wait_until(
        f"{base} ready", lambda: all(_ready(_by_rep(ctx).get(n, []), 1) for n in names), 180
    )
    first = {n: _by_rep(ctx)[n][0] for n in names}
    if trigger == "scale_down":
        time.sleep(16)  # the older replica lands in a later log2 ready-age bucket
        for n in names:
            k.run(["scale", "deploy", n, "-n", NS, "--replicas=2"])
        k.wait_until(
            f"{base} 2 ready", lambda: all(_ready(_by_rep(ctx).get(n, []), 2) for n in names), 180
        )
    reps: list[dict[str, Any]] = []

    def trigger_all() -> None:
        for i, n in enumerate(names, 1):
            views = _by_rep(ctx)[n]
            target = (
                next(v for v in views if v["uid"] != first[n]["uid"])
                if trigger == "scale_down"
                else first[n]
            )
            k.run(["label", "pod", target["name"], "-n", NS, f"{QUARANTINE}=true"])
            rep = _start(ctx, n, i, target, set())
            rep["obs"] = _apply_step(ctx, n, target["name"], step)
            rep["known"] = {v["uid"] for v in _by_rep(ctx)[n]}
            rep["t_action"] = time.monotonic()
            reps.append(rep)  # watched from here on, before the trigger is sent
            _trigger(ctx, trigger, n)

    ctx.rs.watch_while(trigger_all, lambda: _poll(ctx, reps, WINDOW[trigger]), POLL)
    _cleanup(ctx)
    return reps


def _drain_one(ctx: Any, step: str, rep_no: int, *, force: bool = False) -> dict[str, Any]:
    k = ctx.kube
    trigger = "drain_force" if force else "drain"
    name = f"{_slug(trigger, step)}-r{rep_no:02d}"
    k.apply(_deployment(ctx, name, 1))
    k.wait_until(f"{name} ready", lambda: _ready(_by_rep(ctx).get(name, []), 1), 180)
    pod = _by_rep(ctx)[name][0]
    k.run(["label", "pod", pod["name"], "-n", NS, f"{QUARANTINE}=true"])
    rep = _start(ctx, name, rep_no, pod, set())
    rep["obs"] = _apply_step(ctx, name, pod["name"], step)
    rep["known"] = {v["uid"] for v in _by_rep(ctx)[name]}
    node = pod["node"]
    procs: list[Any] = []
    rep["t_action"] = time.monotonic()  # reset when drain starts

    def trigger_all() -> None:
        rep["t_action"] = time.monotonic()
        procs.append(k.popen(drain_args(node, name, force=force)))

    try:
        ctx.rs.watch_while(trigger_all, lambda: _poll(ctx, [rep], WINDOW[trigger]), POLL)
        (proc,) = procs
        _, err = proc.communicate(timeout=90)
        rep["obs"]["drain_rc"] = proc.returncode
        rep["obs"]["drain_force"] = force
        rep["obs"]["drain_error"] = err.strip().splitlines()[-1][:200] if proc.returncode else ""
        rep["trigger_failed"] = proc.returncode != 0  # stated by kubectl, not inferred
        rep["obs"].update(drain_outcome(_by_rep(ctx).get(name, []), rep["uid"]))
    finally:
        k.run(["uncordon", node])
    _cleanup(ctx)
    return rep


def _paused_restart_check(ctx: Any) -> str:
    k = ctx.kube
    name = "b5-paused-check"
    k.apply(_deployment(ctx, name, 1))
    k.run(["rollout", "pause", "deploy", name, "-n", NS])
    proc = k.run(["rollout", "restart", "deploy", name, "-n", NS], check=False)
    _cleanup(ctx)
    return f"rc={proc.returncode} {proc.stderr.strip()[:200]}"


def run(ctx: Any) -> dict[str, Any]:
    k = ctx.kube
    k.ensure_namespace(NS, ctx.image, ctx.workloads)
    k.apply(_quarantine_policy())
    _cleanup(ctx)
    records: list[dict[str, Any]] = []
    restart_paused = _paused_restart_check(ctx)
    for trigger, step in SUBCASES:
        ctx.log(f"deployment {trigger} {step or '-'}")
        if trigger in ("drain", "drain_force"):
            force = trigger == "drain_force"
            reps = [_drain_one(ctx, step, i, force=force) for i in range(1, ctx.reps + 1)]
        else:
            reps = _batch(ctx, trigger, step)
        for rep in reps:
            rep["obs"]["kubectl_restart_paused"] = restart_paused
        records += _records(ctx, trigger, step, reps)
    return {"records": records, "notes": NOTES, "not_measured": NOT_MEASURED}
