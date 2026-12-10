"""B10 · Network isolation: policy union, established connections, latency, probes (TASK-025, D20).

A client pod (the suspect) talks to an echo server pod over two streams, both
logged by the client with a timestamp every ~100 ms:

- ``est``: one TCP connection opened at start and never reopened (sends a line,
  waits up to 0.3 s for the echo);
- ``new``: a fresh TCP connection every 100 ms (connect, send, echo, close).

The isolation is a policy selecting only the client, applied at ``t_action``.
Subcases (client on br-spike-worker; server on the same node or on br-spike-worker2):

- ``new_conn_*`` / ``established_*``: Kubernetes deny-all NetworkPolicy
  (Ingress + Egress). Holds when the stream ends in failures; ``t_first_drop`` is
  the start of the final failure run. Does not hold when data still passes at the
  end of the window: ``t_revert`` is then the last success.
- ``union_app_allow[+step]``: a permissive app policy (allow all ingress and
  egress of the client) exists; the Kubernetes deny-all is added. Extra steps:
  a Calico ``NetworkPolicy`` with ``action: Deny`` and ``order`` 10, and a
  ``ClusterNetworkPolicy`` (policy.networking.k8s.io/v1alpha2, the successor of
  AdminNetworkPolicy) in the ``Admin`` tier with ``Deny``.
- ``probes_isolated`` (probe exec | httpGet | tcpSocket): the agent with a
  liveness probe gets the deny-all; does the kubelet probe still pass?
"""

from __future__ import annotations

import copy
import time
from collections.abc import Mapping, Sequence
from typing import Any

NS = "spike-b10"
CASE = "netpol"
PORT = 9100
POLL = 0.5
WINDOW = 15.0
PROBE_WINDOW = 45.0
MIN_FAIL_S = 1.0  # a stream counts as cut after >= 1 s of nothing but failures

Event = tuple[float, str, bool]

SERVER = """\
import socketserver
class H(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            d = self.request.recv(64)
            if not d:
                return
            self.request.sendall(d)
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer.daemon_threads = True
socketserver.ThreadingTCPServer(("0.0.0.0", 9100), H).serve_forever()
"""

CLIENT = """\
import socket, sys, threading, time
host, port = sys.argv[1], int(sys.argv[2])
def log(*a, t=None):
    print("%.3f" % (time.monotonic() if t is None else t), *a, flush=True)
def est():
    while True:
        try:
            s = socket.create_connection((host, port), timeout=1)
            break
        except OSError as e:
            log("setup", "connect-fail", type(e).__name__)
            time.sleep(0.1)
    log("setup", "connected")
    s.settimeout(0.3)
    seq = 0
    while True:
        seq += 1
        try:
            s.sendall(b"%d\\n" % seq)
            if not s.recv(64):
                log("est", "fail", "closed")
                return
            log("est", "ok", seq)
        except OSError as e:
            log("est", "fail", type(e).__name__)
        time.sleep(0.1)
def new():
    while True:
        t = time.monotonic()
        try:
            with socket.create_connection((host, port), timeout=0.3) as c:
                c.settimeout(0.3)
                c.sendall(b"n\\n")
                log("new", "ok" if c.recv(8) else "fail", t=t)
        except OSError as e:
            log("new", "fail", type(e).__name__, t=t)
        time.sleep(max(0.0, 0.1 - (time.monotonic() - t)))
threading.Thread(target=est, daemon=True).start()
new()
"""

NOTES = [
    (
        "netpol: rung 2 answer: NO. A Kubernetes NetworkPolicy deny-all (Ingress + Egress) on the "
        "suspect pod does not deny when a permissive app policy (ingress [{}], egress [{}]) also "
        "selects the pod: Kubernetes policies are unioned and the allow wins (union_app_allow, "
        "cross node, Calico v3.33.1, 10 reps x 2 runs). A Calico NetworkPolicy with action Deny "
        "and order 10 (< 1000), or a ClusterNetworkPolicy (v1alpha2) in the Admin tier, does deny "
        "new connections in ~0.3 s including the kubectl apply. No variant, with or without the "
        "permissive policy, cuts an already established TCP connection within the 15 s window"
    ),
    (
        "netpol: all times are time.monotonic(): the client pod logs CLOCK_MONOTONIC, which the "
        "kind node containers share with the host running kubectl (same kernel); wall time is only "
        "observations.wall_label_at_action. apply_s < 0 or any time before t_action raises"
    ),
    (
        "netpol: new-connection attempts are logged with their start time; client on "
        "br-spike-worker; server on br-spike-worker (same node) or br-spike-worker2 (cross node); "
        "both streams logged by the client every ~100 ms when passing (a failed attempt takes the "
        "0.3 s timeout)"
    ),
    (
        "netpol: t_action = just before kubectl apply of the isolation; "
        "t_first_drop = start of the final failure run, which must span >= 1 s of failures "
        "(about 3 failed attempts) to count as cut; t_revert = last success seen when the stream "
        "was still passing at the end of the 15 s window"
    ),
    (
        "netpol: union subcases run cross node with a permissive app policy "
        "(podSelector app=b10-client, ingress [{}], egress [{}]) already in place"
    ),
    (
        "netpol: calico_deny = crd.projectcalico.org/v1 NetworkPolicy, order 10, Deny in and out; "
        "cluster_network_policy = policy.networking.k8s.io/v1alpha2 ClusterNetworkPolicy, tier "
        "Admin, priority 10, Deny in and out"
    ),
    (
        "netpol: probes_isolated = agent with liveness probe (period 5 s, failure 3, timeout 1 s) "
        "and the Kubernetes deny-all (agent heartbeats to the sink counted to show the isolation "
        "is on); t_first_probe_fail from Unhealthy events (1 s resolution, wall clock, placed "
        "relative to the action), t_restart = first poll that saw restartCount rise; 45 s window"
    ),
]


def parse_log(text: str) -> list[Event]:
    """``<epoch> <stream> ok|fail ...`` lines; anything else is skipped."""
    events: list[Event] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[2] not in ("ok", "fail"):
            continue
        try:
            t = float(parts[0])
        except ValueError:
            continue
        events.append((t, parts[1], parts[2] == "ok"))
    return events


def stream_outcome(
    events: Sequence[Event], stream: str, t_action: float
) -> tuple[float | None, float | None]:
    """(t_first_drop, None) when the stream ends in >= MIN_FAIL_S of failures after the
    action; otherwise (None, last success after the action, or None without events)."""
    after = _after(events, stream, t_action)
    drop = drop_time(events, stream, t_action)
    if drop is not None and after[-1][0] - drop >= MIN_FAIL_S:
        return drop, None
    oks = [t for t, _, ok in after if ok]
    if oks:
        return None, oks[-1]
    return None, (after[-1][0] if after else None)


def _after(events: Sequence[Event], stream: str, t: float) -> list[Event]:
    return [e for e in events if e[1] == stream and e[0] > t]


def drop_time(events: Sequence[Event], stream: str, t_action: float) -> float | None:
    """Start of the final run of failures after the action; None if it ends in success."""
    after = _after(events, stream, t_action)
    if not after or after[-1][2]:
        return None
    start = after[-1][0]
    for t, _, ok in reversed(after):
        if ok:
            break
        start = t
    return start


def last_ok(events: Sequence[Event], stream: str, after: float) -> float | None:
    oks = [e[0] for e in _after(events, stream, after) if e[2]]
    return oks[-1] if oks else None


def count(events: Sequence[Event], stream: str, after: float) -> tuple[int, int]:
    """(successes, failures) of a stream after a time."""
    evs = _after(events, stream, after)
    return sum(1 for e in evs if e[2]), sum(1 for e in evs if not e[2])


def deny_all(name: str, namespace: str, selector: Mapping[str, str]) -> dict[str, Any]:
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {
            "podSelector": {"matchLabels": dict(selector)},
            "policyTypes": ["Ingress", "Egress"],
        },
    }


def app_allow(name: str, namespace: str, selector: Mapping[str, str]) -> dict[str, Any]:
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {
            "podSelector": {"matchLabels": dict(selector)},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [{}],
            "egress": [{}],
        },
    }


def calico_deny(name: str, namespace: str, selector: Mapping[str, str]) -> dict[str, Any]:
    if len(selector) != 1:
        raise ValueError("calico_deny takes exactly one label")
    ((key, value),) = selector.items()
    return {
        "apiVersion": "crd.projectcalico.org/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {
            "order": 10,
            "selector": f"{key} == '{value}'",
            "types": ["Ingress", "Egress"],
            "ingress": [{"action": "Deny"}],
            "egress": [{"action": "Deny"}],
        },
    }


def cnp_deny(name: str, namespace: str, selector: Mapping[str, str]) -> dict[str, Any]:
    return {
        "apiVersion": "policy.networking.k8s.io/v1alpha2",
        "kind": "ClusterNetworkPolicy",
        "metadata": {"name": name},
        "spec": {
            "tier": "Admin",
            "priority": 10,
            "subject": {
                "pods": {
                    "namespaceSelector": {
                        "matchLabels": {"kubernetes.io/metadata.name": namespace}
                    },
                    "podSelector": {"matchLabels": dict(selector)},
                }
            },
            "ingress": [{"name": "deny-in", "action": "Deny", "from": [{"namespaces": {}}]}],
            "egress": [{"name": "deny-out", "action": "Deny", "to": [{"namespaces": {}}]}],
        },
    }


# --- cluster part (D20: measured, not unit-tested) -----------------------------


def _pod(
    ctx: Any, name: str, labels: Mapping[str, str], node: str, args: Sequence[str]
) -> dict[str, Any]:
    d = ctx.workloads.agent_deployment("A", "none", ctx.image)
    spec = copy.deepcopy(d["spec"]["template"]["spec"])
    spec["nodeSelector"] = {"kubernetes.io/hostname": node}
    c = spec["containers"][0]
    c["name"] = "net"
    c["command"] = ["/usr/bin/python3", "-I", "-c", *args]
    c["ports"] = [{"containerPort": PORT}]
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": NS, "labels": {"spike/case": "b10", **labels}},
        "spec": spec,
    }


def _logs(ctx: Any, pod: str) -> str:
    out: str = ctx.kube.run(["logs", pod, "-n", NS]).stdout
    return out


def _pod_json(ctx: Any, name: str) -> dict[str, Any]:
    item: dict[str, Any] = ctx.kube.get(["pod", name, "-n", NS])
    return item


def _servers(ctx: Any) -> dict[str, str]:
    w = ctx.workloads
    k = ctx.kube
    k.apply(
        _pod(ctx, "b10-server-same", {"app": "b10-server"}, w.AGENT_NODE, [SERVER]),
        _pod(ctx, "b10-server-cross", {"app": "b10-server"}, w.SINK_NODE, [SERVER]),
    )
    ips: dict[str, str] = {}

    def ready() -> bool:
        for key in ("same", "cross"):
            v = _pod_json(ctx, f"b10-server-{key}")
            if not ctx.rs.pod_view(v)["ready"]:
                return False
            ips[key] = v["status"]["podIP"]
        return True

    k.wait_until("servers ready", ready, 120)
    return ips


def _delete(ctx: Any, *args: str) -> None:
    ctx.kube.run(["delete", *args, "--ignore-not-found", "--wait=true"])


def _isolation(kind: str, name: str, selector: Mapping[str, str]) -> dict[str, Any]:
    if kind == "calico_deny":
        return calico_deny(name, NS, selector)
    if kind == "cluster_network_policy":
        return cnp_deny(name, NS, selector)
    return deny_all(name, NS, selector)


def _delete_isolation(ctx: Any, kind: str, name: str) -> None:
    if kind == "calico_deny":
        _delete(ctx, "networkpolicies.crd.projectcalico.org", name, "-n", NS)
    elif kind == "cluster_network_policy":
        _delete(ctx, "clusternetworkpolicies.policy.networking.k8s.io", name)
    else:
        _delete(ctx, "networkpolicies.networking.k8s.io", name, "-n", NS)


def _stream_record(
    ctx: Any,
    variant: str,
    rep: int,
    t_action: float,
    uid: str,
    events: Sequence[Event],
    stream: str,
    step: str,
    obs: Mapping[str, Any],
) -> dict[str, Any]:
    drop, still = stream_outcome(events, stream, t_action)
    oks, fails = count(events, stream, t_action)
    if drop is None and still is None:
        raise ValueError(f"{variant} rep {rep}: no {stream} events after the action")
    return ctx.record(
        case=CASE,
        variant=variant,
        rep=rep,
        t_action=t_action,
        uid_before=uid,
        uid_after=uid,
        t_first_drop=drop,
        t_revert=still,
        extra_step=step,
        observations={**obs, "stream": stream, "ok_after_action": oks, "fail_after_action": fails},
    )


STEP_TEXT = {
    "": "",
    "calico_deny": "Calico NetworkPolicy action Deny, order 10 (before Kubernetes policies)",
    "cluster_network_policy": "ClusterNetworkPolicy tier Admin, Deny (v1alpha2)",
}


def _experiment(
    ctx: Any, exp: str, rep: int, ip: str, kind: str, union: bool
) -> list[dict[str, Any]]:
    k = ctx.kube
    name = f"b10-{exp.replace('_', '-')}-r{rep:02d}"
    sel = {"spike/rep": name}
    k.apply(
        _pod(
            ctx,
            name,
            {"app": "b10-client", **sel},
            ctx.workloads.AGENT_NODE,
            [CLIENT, ip, str(PORT)],
        )
    )

    def warm() -> bool:
        ev = parse_log(_logs(ctx, name)) if ctx.rs.pod_view(_pod_json(ctx, name))["ready"] else []
        return sum(1 for e in ev if e[1] == "est" and e[2]) >= 5 and any(
            e[1] == "new" and e[2] for e in ev
        )

    k.wait_until(f"{name} warm", warm, 120, POLL)
    uid = _pod_json(ctx, name)["metadata"]["uid"]
    policy = _isolation(kind, f"iso-{name}", sel)
    t_action = time.monotonic()
    k.apply(policy)
    apply_s = round(time.monotonic() - t_action, 3)
    if apply_s < 0:
        raise ValueError(f"{name}: negative apply time {apply_s}")
    time.sleep(WINDOW)
    events = parse_log(_logs(ctx, name))
    _delete_isolation(ctx, kind, f"iso-{name}")
    _delete(ctx, "pod", name, "-n", NS)
    before_ok = count(events, "est", 0.0)[0] - count(events, "est", t_action)[0]
    obs = {
        "apply_s": apply_s,
        "server_ip": ip,
        "est_ok_before_action": before_ok,
        "isolation": kind,
    }
    step = STEP_TEXT[kind if kind != "deny_all" else ""]
    if union:
        variant = "union_app_allow" + ("" if kind == "deny_all" else f"+{kind}")
        return [
            _stream_record(ctx, variant, rep, t_action, uid, events, "new", step, obs),
            _stream_record(
                ctx, variant + "/established", rep, t_action, uid, events, "est", step, obs
            ),
        ]
    where = "same_node" if exp.endswith("same") else "cross_node"
    return [
        _stream_record(ctx, f"new_conn_{where}", rep, t_action, uid, events, "new", step, obs),
        _stream_record(ctx, f"established_{where}", rep, t_action, uid, events, "est", step, obs),
    ]


def _beats(text: str, after: float) -> tuple[int, int]:
    """Agent heartbeats to the sink after a time: (ok, failed). Shows the isolation is on."""
    ok = failed = 0
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[1] == "beat" and float(parts[0]) > after:
            ok, failed = (ok + 1, failed) if parts[3] == "sink=ok" else (ok, failed + 1)
    return ok, failed


def _unhealthy(ctx: Any) -> dict[str, list[float]]:
    out: dict[str, list[float]] = {}
    items = ctx.kube.get(["events", "-n", NS, "--field-selector", "reason=Unhealthy"])["items"]
    for e in items:
        t = ctx.rs.parse_time(
            e.get("eventTime") or e.get("firstTimestamp") or e.get("lastTimestamp")
        )
        if t is not None:
            out.setdefault(e["involvedObject"]["name"], []).append(t)
    return out


def _probes(ctx: Any) -> list[dict[str, Any]]:
    k = ctx.kube
    reps: list[dict[str, Any]] = []
    objs = []
    for probe in ("exec", "httpGet", "tcpSocket"):
        for i in range(1, ctx.reps + 1):
            name = f"b10-probe-{probe.lower()}-r{i:02d}"
            d = copy.deepcopy(ctx.workloads.agent_deployment("A", probe, ctx.image))
            d["metadata"]["name"] = name
            d["metadata"]["namespace"] = NS
            d["metadata"]["labels"]["spike/name"] = name
            d["spec"]["selector"]["matchLabels"]["spike/name"] = name
            d["spec"]["template"]["metadata"]["labels"].update(
                {"spike/name": name, "spike/rep": name, "spike/case": "b10"}
            )
            objs.append(d)
            reps.append({"name": name, "probe": probe, "rep": i})
    k.apply(*objs)

    def views() -> dict[str, dict[str, Any]]:
        out = {}
        for v in k.pods(NS, "spike/case=b10"):
            if not v["deleting"] and v["labels"].get("spike/rep", "").startswith("b10-probe-"):
                out[v["labels"]["spike/rep"]] = v
        return out

    k.wait_until(
        "probe pods ready",
        lambda: all(r["name"] in (vs := views()) and vs[r["name"]]["ready"] for r in reps),
        240,
        1.0,
    )
    time.sleep(16)  # a few probe periods before isolating
    current = views()
    for r in reps:
        v = current[r["name"]]
        r.update(
            {
                "uid": v["uid"],
                "pod": v["name"],
                "restarts_before": v["restarts"],
                "t_restart": None,
                "restarts_after": v["restarts"],
            }
        )
    active: list[dict[str, Any]] = []

    def trigger_all() -> None:
        for r in reps:
            r["t_action"] = time.monotonic()
            r["wall_action"] = time.time()  # only to place wall-clock logs and events
            active.append(r)
            k.apply(deny_all(f"iso-{r['name']}", NS, {"spike/rep": r["name"]}))

    def poll() -> bool:
        snapshot = list(active)  # before the GET
        current = views()
        now = time.monotonic()  # when the GET returned
        for r in snapshot:
            v = current.get(r["name"])
            if v is None:
                continue
            if v["uid"] != r["uid"]:
                r["uid_after"] = v["uid"]
            r["restarts_after"] = max(r["restarts_after"], v["restarts"])
            if v["restarts"] > r["restarts_before"] and r["t_restart"] is None:
                r["t_restart"] = now
        return len(active) == len(reps) and all(now - r["t_action"] >= PROBE_WINDOW for r in active)

    ctx.rs.watch_while(trigger_all, poll, 1.0)
    unhealthy = _unhealthy(ctx)
    records = []
    for r in reps:
        beats = _beats(_logs(ctx, r["pod"]), r["wall_action"] + 2.0)  # agent logs wall time
        fails = sorted(
            r["t_action"] + max(0.0, t - r["wall_action"])
            for t in unhealthy.get(r["pod"], [])
            if t >= r["wall_action"] - 1.0  # event times have 1 s resolution
        )
        records.append(
            ctx.record(
                case=CASE,
                variant="probes_isolated",
                probe=r["probe"],
                rep=r["rep"],
                t_action=r["t_action"],
                uid_before=r["uid"],
                uid_after=r.get("uid_after", r["uid"]),
                t_first_probe_fail=fails[0] if fails else None,
                t_restart=r["t_restart"],
                restart_count_before=r["restarts_before"],
                restart_count_after=r["restarts_after"],
                observations={
                    "unhealthy_events": len(fails),
                    "window_s": PROBE_WINDOW,
                    "agent_beats_to_sink_ok_after_isolation": beats[0],
                    "agent_beats_to_sink_failed_after_isolation": beats[1],
                },
            )
        )
    k.run(["delete", "deploy", "-n", NS, "-l", "spike/case=b10", "--wait=true", "--timeout=180s"])
    k.run(["delete", "netpol", "--all", "-n", NS, "--wait=true"])
    return records


def run(ctx: Any) -> dict[str, Any]:
    k = ctx.kube
    k.ensure_namespace(NS, ctx.image, ctx.workloads)
    k.run(["delete", "netpol", "--all", "-n", NS, "--wait=true"])
    k.run(["delete", "networkpolicies.crd.projectcalico.org", "--all", "-n", NS, "--wait=true"])
    k.run(
        ["delete", "deploy,pod", "-n", NS, "-l", "spike/case=b10", "--wait=true", "--timeout=180s"]
    )
    ips = _servers(ctx)
    records: list[dict[str, Any]] = []
    plan = (
        ("iso_same", ips["same"], "deny_all", False),
        ("iso_cross", ips["cross"], "deny_all", False),
        ("union", ips["cross"], "deny_all", True),
        ("union_calico", ips["cross"], "calico_deny", True),
        ("union_cnp", ips["cross"], "cluster_network_policy", True),
    )
    for exp, ip, kind, union in plan:
        ctx.log(f"netpol {exp}")
        if union:
            k.apply(app_allow("app-allow", NS, {"app": "b10-client"}))
        for rep in range(1, ctx.reps + 1):
            records += _experiment(ctx, exp, rep, ip, kind, union)
        if union:
            _delete(ctx, "netpol", "app-allow", "-n", NS)
    ctx.log("netpol probes_isolated")
    records += _probes(ctx)
    _delete(ctx, "pod", "b10-server-same", "b10-server-cross", "-n", NS)
    return {"records": records, "notes": NOTES}
