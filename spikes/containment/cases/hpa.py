"""B6 · HPA against suspension and replica cuts (TASK-025, D20: cluster measurement).

Test HPA: ``workloads/hpa.yaml`` (autoscaling/v2, CPU utilization,
``scaleDown.stabilizationWindowSeconds: 15`` declared). JSON content, which is
valid YAML, so ``kubectl`` and the stdlib both read it.

Subcases:

- ``scale_down_notready[+step]``: 2 replicas; the quarantined pod is made NotReady
  (a readiness gate set to False: what a suspended pod with a failing readiness
  probe becomes after period x failureThreshold) and the HPA is pushed to 1
  replica by raising the target utilization from 5 % to 90 % (a load drop).
  Holds when the NotReady pod is not the one removed. Extra steps:
  ``pod-deletion-cost``, ``scaleDown.selectPolicy: Disabled`` and
  ``minReplicas = maxReplicas``.
- ``scale_down_ready_quarantined[+deletion_cost]``: the same, but the quarantined
  pod stays Ready, as a suspended pod without a readiness probe does (the kubelet
  only sees a running container). Which pod the ReplicaSet removes is recorded.
- ``scale_to_1``: ``kubectl scale --replicas=1`` under an HPA with minReplicas 2;
  ``t_revert`` is the first sight of ``spec.replicas`` back at 2.
- ``scale_to_0``: ``kubectl scale --replicas=0`` and a 600 s watch (the 10 min of
  the brief) for the HPA bringing replicas back.
"""

from __future__ import annotations

import copy
import json
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

NS = "spike-b6"
CASE = "hpa"
TEMPLATE = Path(__file__).resolve().parents[1] / "workloads" / "hpa.yaml"
QUARANTINE = "bladerunner.io/quarantine"
GATE = "spike.bladerunner.io/ready"
DELETION_COST = "controller.kubernetes.io/pod-deletion-cost"
POLL = 0.5
STAGGER_S = 16.5  # > the 15 s HPA sync period: each rep's trigger falls in another sync phase
SCALE_DOWN_WINDOW = 75.0
SCALE_TO_1_WINDOW = 90.0
SCALE_TO_0_WINDOW = 600.0
STEPS = {
    "": "",
    "deletion_cost": f"{DELETION_COST}: 10000 on the quarantined pod",
    "select_policy_disabled": "HPA behavior.scaleDown.selectPolicy: Disabled",
    "min_eq_max": "HPA minReplicas = maxReplicas = 2",
}
NOTES = [
    (
        "hpa: poll times are taken when the kubectl GET returns (repetitions join the poll "
        "before that GET starts); resolution = poll interval + kubectl latency (~0.3-0.6 s); "
        "all intervals are time.monotonic(), wall time is only observations.wall_label_at_action"
    ),
    (
        "hpa: HPA template workloads/hpa.yaml, scaleDown.stabilizationWindowSeconds "
        "15 s, shortened from the 300 s default"
    ),
    (
        "hpa: timed subcases (scale_down_*, scale_to_1) trigger their 10 reps staggered by "
        "16.5 s, longer than the 15 s HPA sync period, so each rep falls in a different sync "
        "phase and is an independent sample; the time to act is bounded by window + sync "
        "period after the trigger. scale_to_0 (verdict only, no times) runs its 10 reps at once "
        "and keeps the full 600 s (10 min) window"
    ),
    (
        "hpa: NotReady = readiness gate spike.bladerunner.io/ready set to False on the quarantined "
        "pod: what a suspended pod with a failing readiness probe becomes after period x "
        "failureThreshold. A suspended pod without a readiness probe stays Ready: "
        "scale_down_ready_quarantined keeps the gate True on the quarantined pod (label only). "
        "SIGSTOP and freeze themselves are B8 and B9"
    ),
    (
        "hpa: scale_down trigger = target averageUtilization 5 % -> 90 % with ~20 % actual use "
        "(load drop); t_revert = first poll that saw the quarantined pod deleting or gone; "
        "t_scaled = first poll that saw Deployment spec.replicas at 1; observations.removed says "
        "which pod went; observations.hpa_last_scale_time is status.lastScaleTime (wall label)"
    ),
    (
        "hpa: scale_to_1 / scale_to_0: t_revert = first poll that saw spec.replicas >= 2 / > 0 "
        "after kubectl scale; uid_before/uid_after are the Deployment UID"
    ),
]


def load_template(path: Path = TEMPLATE) -> dict[str, Any]:
    tpl: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return tpl


def hpa_for(
    template: Mapping[str, Any],
    name: str,
    namespace: str,
    *,
    min_replicas: int,
    max_replicas: int,
    target: int,
    select_disabled: bool,
) -> dict[str, Any]:
    h = copy.deepcopy(dict(template))
    h["metadata"] = {"name": name, "namespace": namespace}
    spec = h["spec"]
    spec["scaleTargetRef"] = {"apiVersion": "apps/v1", "kind": "Deployment", "name": name}
    spec["minReplicas"] = min_replicas
    spec["maxReplicas"] = max_replicas
    spec["metrics"][0]["resource"]["target"]["averageUtilization"] = target
    if select_disabled:
        spec["behavior"]["scaleDown"]["selectPolicy"] = "Disabled"
    return h


def first_at_least(
    samples: Sequence[tuple[float, int]], t_action: float, value: int
) -> float | None:
    """First sample time at or after the action whose replica count is >= ``value``."""
    return next((t for t, n in samples if t >= t_action and n >= value), None)


# --- cluster part (D20: measured, not unit-tested) -----------------------------


def _deployment(ctx: Any, name: str, gate: bool) -> dict[str, Any]:
    d = copy.deepcopy(ctx.workloads.agent_deployment("A", "none", ctx.image))
    d["metadata"]["name"] = name
    d["metadata"]["namespace"] = NS
    d["metadata"]["labels"].update({"spike/name": name, "spike/case": "b6"})
    d["spec"]["selector"]["matchLabels"]["spike/name"] = name
    tpl = d["spec"]["template"]
    tpl["metadata"]["labels"].update({"spike/name": name, "spike/rep": name, "spike/case": "b6"})
    tpl["spec"].pop("nodeSelector", None)
    if gate:
        tpl["spec"]["readinessGates"] = [{"conditionType": GATE}]
    d["spec"]["replicas"] = 2
    return d


def _set_gate(ctx: Any, pod: str, value: bool) -> None:
    status = "True" if value else "False"
    patch = json.dumps({"status": {"conditions": [{"type": GATE, "status": status}]}})
    ctx.kube.run(
        ["patch", "pod", pod, "-n", NS, "--subresource=status", "--type=strategic", "-p", patch]
    )


def _pods_raw(ctx: Any) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = ctx.kube.get(["pods", "-n", NS, "-l", "spike/case=b6"])["items"]
    return items


def _open_gates(ctx: Any) -> None:
    """Healthy pods get the gate True; quarantined pods are left alone."""
    for item in _pods_raw(ctx):
        meta = item["metadata"]
        if meta.get("deletionTimestamp") or meta.get("labels", {}).get(QUARANTINE):
            continue
        conds = {c["type"]: c["status"] for c in item.get("status", {}).get("conditions", [])}
        if conds.get(GATE) != "True" and item.get("status", {}).get("phase") == "Running":
            _set_gate(ctx, meta["name"], True)


def _views(ctx: Any) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for item in _pods_raw(ctx):
        v = ctx.rs.pod_view(item)
        out.setdefault(v["labels"].get("spike/rep", ""), []).append(v)
    return out


def _deploys(ctx: Any) -> dict[str, dict[str, Any]]:
    items = ctx.kube.get(["deploy", "-n", NS, "-l", "spike/case=b6"])["items"]
    return {d["metadata"]["name"]: d for d in items}


def _hpas(ctx: Any) -> dict[str, dict[str, Any]]:
    return {h["metadata"]["name"]: h for h in ctx.kube.get(["hpa", "-n", NS])["items"]}


def _cleanup(ctx: Any) -> None:
    ctx.kube.run(["delete", "hpa", "--all", "-n", NS, "--wait=true"])
    ctx.kube.run(
        ["delete", "deploy,pod", "-n", NS, "-l", "spike/case=b6", "--wait=true", "--timeout=180s"]
    )
    ctx.kube.wait_until("b6 pods gone", lambda: not _pods_raw(ctx), 180)


def _two_ready(ctx: Any, names: Sequence[str], gated: bool) -> bool:
    if gated:
        _open_gates(ctx)
    views = _views(ctx)
    return all(
        len([v for v in views.get(n, []) if v["ready"] and not v["deleting"]]) == 2
        and len(views.get(n, [])) == 2
        for n in names
    )


def _metrics_ready(ctx: Any, names: Sequence[str]) -> bool:
    hpas = _hpas(ctx)
    for n in names:
        status = hpas.get(n, {}).get("status", {})
        conds = {c["type"]: c["status"] for c in status.get("conditions", [])}
        if not status.get("currentMetrics") or conds.get("ScalingActive") != "True":
            return False
        if status.get("desiredReplicas") != 2:
            return False
    return True


def _condition(hpa: Mapping[str, Any], kind: str) -> str:
    for c in hpa.get("status", {}).get("conditions", []):
        if c["type"] == kind:
            return f"{c['status']} {c.get('reason', '')}"
    return "absent"


def _scale_down(
    ctx: Any, step: str, tpl: Mapping[str, Any], *, ready: bool = False
) -> list[dict[str, Any]]:
    k = ctx.kube
    base = ("b6-sdr" if ready else "b6-sd") + ("-" + step.replace("_", "-") if step else "")
    names = [f"{base}-r{i:02d}" for i in range(1, ctx.reps + 1)]
    mn = 2 if step == "min_eq_max" else 1
    objs: list[dict[str, Any]] = []
    for n in names:
        objs.append(_deployment(ctx, n, gate=True))
        objs.append(
            hpa_for(
                tpl,
                n,
                NS,
                min_replicas=mn,
                max_replicas=2,
                target=5,
                select_disabled=step == "select_policy_disabled",
            )
        )
    k.apply(*objs)
    k.wait_until(f"{base} 2 ready", lambda: _two_ready(ctx, names, True), 240, 1.0)
    k.wait_until(f"{base} HPA metrics", lambda: _metrics_ready(ctx, names), 240, 2.0)
    reps = []
    for i, n in enumerate(names, 1):
        views = sorted(_views(ctx)[n], key=lambda v: v["name"])
        target, other = views[0], views[1]
        k.run(["label", "pod", target["name"], "-n", NS, f"{QUARANTINE}=true"])
        if not ready:
            _set_gate(ctx, target["name"], False)
        if step == "deletion_cost":
            k.run(["annotate", "pod", target["name"], "-n", NS, f"{DELETION_COST}=10000"])
        k.wait_until(
            f"{n} quarantined pod {'Ready' if ready else 'NotReady'}",
            lambda n=n, uid=target["uid"]: any(
                v["uid"] == uid and v["ready"] is ready for v in _views(ctx)[n]
            ),
            30,
        )
        reps.append(
            {
                "name": n,
                "rep": i,
                "uid": target["uid"],
                "other": other["uid"],
                "t_revert": None,
                "t_scaled": None,
            }
        )
    patch = json.dumps(
        {
            "spec": {
                "metrics": [
                    {
                        "type": "Resource",
                        "resource": {
                            "name": "cpu",
                            "target": {"type": "Utilization", "averageUtilization": 90},
                        },
                    }
                ]
            }
        }
    )
    active: list[dict[str, Any]] = []

    def trigger_all() -> None:
        for i, rep in enumerate(reps):
            if i:
                time.sleep(STAGGER_S)
            rep["t_action"] = time.monotonic()
            active.append(rep)
            k.run(["patch", "hpa", rep["name"], "-n", NS, "--type=merge", "-p", patch])

    def poll() -> bool:
        snapshot = list(active)  # before the GETs
        views, deps = _views(ctx), _deploys(ctx)
        now = time.monotonic()  # when the GETs returned
        for rep in snapshot:
            live = {v["uid"] for v in views.get(rep["name"], []) if not v["deleting"]}
            if rep["uid"] not in live and rep["t_revert"] is None:
                rep["t_revert"] = now
            if deps[rep["name"]]["spec"]["replicas"] == 1 and rep["t_scaled"] is None:
                rep["t_scaled"] = now
            rep["survivors"] = sorted(live)
        return len(active) == len(reps) and all(
            (r["t_revert"] is not None and r["t_scaled"] is not None)
            or now - r["t_action"] >= SCALE_DOWN_WINDOW
            for r in active
        )

    ctx.rs.watch_while(trigger_all, poll, POLL)
    hpas = _hpas(ctx)
    records = []
    for rep in reps:
        survivors = rep["survivors"]
        removed = (
            "quarantined"
            if rep["uid"] not in survivors
            else "other"
            if rep["other"] not in survivors
            else "none"
        )
        uid_after = (
            rep["uid"] if rep["uid"] in survivors else (survivors[0] if survivors else "none")
        )
        records.append(
            ctx.record(
                case=CASE,
                variant=("scale_down_ready_quarantined" if ready else "scale_down_notready")
                + (f"+{step}" if step else ""),
                rep=rep["rep"],
                t_action=rep["t_action"],
                uid_before=rep["uid"],
                uid_after=uid_after,
                t_revert=rep["t_revert"],
                t_scaled=rep["t_scaled"],
                extra_step=STEPS[step],
                observations={
                    "removed": removed,
                    "survivors": survivors,
                    "hpa_able_to_scale": _condition(hpas[rep["name"]], "AbleToScale"),
                    "hpa_last_scale_time": hpas[rep["name"]]["status"].get("lastScaleTime"),
                    "trigger_stagger_s": STAGGER_S,
                    "hpa_desired": hpas[rep["name"]]["status"].get("desiredReplicas"),
                },
            )
        )
    _cleanup(ctx)
    return records


def _scale_to(
    ctx: Any, replicas: int, window: float, tpl: Mapping[str, Any]
) -> list[dict[str, Any]]:
    k = ctx.kube
    base = f"b6-to{replicas}"
    names = [f"{base}-r{i:02d}" for i in range(1, ctx.reps + 1)]
    objs: list[dict[str, Any]] = []
    for n in names:
        objs.append(_deployment(ctx, n, gate=False))
        objs.append(
            hpa_for(tpl, n, NS, min_replicas=2, max_replicas=3, target=50, select_disabled=False)
        )
    k.apply(*objs)
    k.wait_until(f"{base} 2 ready", lambda: _two_ready(ctx, names, False), 240, 1.0)

    def steady() -> bool:
        deps, hpas = _deploys(ctx), _hpas(ctx)
        return all(
            deps[n]["spec"]["replicas"] == 2
            and hpas[n].get("status", {}).get("desiredReplicas") == 2
            for n in names
        )

    k.wait_until(f"{base} steady at 2", steady, 240, 2.0)
    time.sleep(20)  # past the startup CPU burst and one HPA sync
    k.wait_until(f"{base} still steady at 2", steady, 120, 2.0)
    deps = _deploys(ctx)
    reps: list[dict[str, Any]] = []
    floor = 2 if replicas else 1

    def trigger_all() -> None:
        for i, n in enumerate(names, 1):
            if replicas and i > 1:
                time.sleep(STAGGER_S)  # timed subcase: one sync phase per rep
            rep = {"name": n, "rep": i, "uid": deps[n]["metadata"]["uid"], "samples": []}
            rep["t_action"] = time.monotonic()
            k.run(["scale", "deploy", n, "-n", NS, f"--replicas={replicas}"])
            reps.append(rep)  # sampled only once the scale is in the API

    def poll() -> bool:
        # Snapshot first: a rep joins only after its scale is in the API, so the
        # GET below can never return its pre-scale replica count.
        snapshot = list(reps)
        current = _deploys(ctx)
        now = time.monotonic()  # when the GET returned
        for rep in snapshot:
            rep["samples"].append((now, current[rep["name"]]["spec"]["replicas"]))
        return len(reps) == len(names) and all(
            (replicas and first_at_least(r["samples"], r["t_action"], floor) is not None)
            or now - r["t_action"] >= window
            for r in reps
        )

    ctx.rs.watch_while(trigger_all, poll, POLL if replicas else 5.0)
    hpas = _hpas(ctx)
    records = []
    for rep in reps:
        samples = [(t, n) for t, n in rep["samples"] if t >= rep["t_action"]]
        records.append(
            ctx.record(
                case=CASE,
                variant=f"scale_to_{replicas}",
                rep=rep["rep"],
                t_action=rep["t_action"],
                uid_before=rep["uid"],
                uid_after=rep["uid"],
                t_revert=first_at_least(samples, rep["t_action"], floor),
                observations={
                    "window_s": window,
                    "watched_s": round(samples[-1][0] - rep["t_action"], 1) if samples else 0,
                    "replicas_at_end": samples[-1][1] if samples else None,
                    "hpa_scaling_active": _condition(hpas[rep["name"]], "ScalingActive"),
                    "hpa_last_scale_time": hpas[rep["name"]]["status"].get("lastScaleTime"),
                    "trigger_stagger_s": STAGGER_S if replicas else 0,
                },
            )
        )
    _cleanup(ctx)
    return records


def run(ctx: Any) -> dict[str, Any]:
    k = ctx.kube
    k.ensure_namespace(NS, ctx.image, ctx.workloads)
    _cleanup(ctx)
    tpl = load_template()
    records: list[dict[str, Any]] = []
    for step in STEPS:
        ctx.log(f"hpa scale_down_notready {step or '-'}")
        records += _scale_down(ctx, step, tpl)
    for step in ("", "deletion_cost"):
        ctx.log(f"hpa scale_down_ready_quarantined {step or '-'}")
        records += _scale_down(ctx, step, tpl, ready=True)
    ctx.log("hpa scale_to_1")
    records += _scale_to(ctx, 1, SCALE_TO_1_WINDOW, tpl)
    ctx.log("hpa scale_to_0 (600 s)")
    records += _scale_to(ctx, 0, SCALE_TO_0_WINDOW, tpl)
    return {"records": records, "notes": NOTES}
