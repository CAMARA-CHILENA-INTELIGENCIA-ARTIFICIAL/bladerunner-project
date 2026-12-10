"""B9 · Suspension with cgroup.freeze or the runtime's pause (TASK-025, D20: cluster measurement).

From the kind node (``docker exec`` into the ``br-spike-*`` node container
only), one container is frozen: the agent's. The container is found from the
pod status (``containerd://<id>``), its PID with ``crictl inspect`` and its
cgroup v2 directory from ``/proc/<pid>/cgroup``. Methods:

- ``cgroup_freeze``: ``1`` written to ``<cgroup>/cgroup.freeze``;
- ``ctr_pause``: ``ctr -n k8s.io tasks pause <id>`` (containerd/runc pause).

Both are checked with ``frozen 1`` in ``cgroup.events``; a freeze that does not
show there is a failed trigger. Probes: none, exec, httpGet, tcpSocket (agent
variant A, period 5 s, failure 3, timeout 1 s). Measured as in B8: heartbeats
(``kubectl logs -f``, stamped on arrival), first Unhealthy and Killing events
(``--watch-only --output-watch-events``, ADDED and MODIFIED only, stamped on arrival), ``t_restart``, plus a SIGCONT sent 10 s
after the freeze by a process with the agent's UID (``setpriv`` on the node)
and, for a container still frozen at the end of the window, the duration of a
CRI ``StopContainer`` (``crictl stop --timeout 1``) and whether the pod comes
back.
"""

from __future__ import annotations

import copy
import json
import re
import subprocess  # nosec B404 - fixed docker argv, no shell
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any

NS = "spike-b9"
CASE = "suspend_freeze"
METHODS = ("cgroup_freeze", "ctr_pause")
PROBES = ("none", "exec", "httpGet", "tcpSocket")
FREEZE_WINDOW = 90.0
SIGCONT_AFTER = 10.0
STAGGER_S = 2.3  # not a divisor of the 5 s probe period
POLL = 1.0
AGENT_UID = 65532
_CID = re.compile(r"^[0-9a-f]{64}$")
_NODE = re.compile(r"^br-spike-(control-plane|worker\d*)$")
_CGROUP = re.compile(r"^/[A-Za-z0-9_.:/@-]+$")

NOTES: list[str] = [
    (
        "suspend_freeze: concurrent load: the gitops case (B7) was running on the cluster "
        "during all or part of these runs (compare runs[].started of both cases); they share no"
        " namespace, workload or node: spike-b7, the Flux controllers and the registry ran on "
        "br-spike-worker2, spike-b8 and spike-b9 on br-spike-worker; the Flux inventory holds "
        "only spike-b7 objects; the freeze targets only the agent container's own cgroup scope."
        " The times that depend on the API server or the kubelet (t_first_probe_fail, "
        "t_kill_event, t_restart, t_beat_back, StopContainer and the event and log stream "
        "latency) were, for the overlapping part, measured under that concurrent load"
    ),
    (
        "suspend_freeze: kubelet with a frozen container: it does not detect the freeze by "
        "itself. With an exec liveness probe the probe did not count as failed within the 90 s "
        "window (about 18 probe periods of 5 s, 6 x failureThreshold 3): runc refuses to exec "
        "into a frozen or paused container and the kubelet reports 'Liveness probe errored and "
        "resulted in unknown state' (observations.first_unhealthy_message), which does not "
        "count toward failureThreshold, so the kubelet did not kill the container within the "
        "window and the freeze held for the whole window. With httpGet the probe times out, and with "
        "tcpSocket it fails once the listen backlog is full (the kernel keeps completing "
        "handshakes for the frozen process until then); after failureThreshold failures the "
        "kubelet kills the frozen container (Killing event) and restarts it: SIGKILL "
        "terminates a cgroup v2 frozen task, so the pod is not left stuck. Without a probe the "
        "container stays frozen and the pod Running and Ready"
    ),
    (
        "suspend_freeze: StopContainer on a container still frozen at the end of the window "
        "(crictl stop --timeout 1, the CRI call the kubelet makes, with the timeout it would "
        "take from this pod's terminationGracePeriodSeconds: 1): it returned after 1.13 to "
        "1.19 s (observations.stop_container.stop_s) = the 1 s grace period plus about 0.15 s, "
        "with the container EXITED, and the kubelet started a new container; a frozen "
        "container does not block StopContainer. A frozen agent cannot handle SIGTERM, so "
        "StopContainer takes the whole grace period (30 s by default) before SIGKILL. Deleting "
        "the pod while it is frozen was not measured (the case thaws before deleting); that the "
        "pod is not left stuck rests on the kubelet liveness kill (httpGet, tcpSocket)"
    ),
    (
        "suspend_freeze: SIGCONT sent 10 s after the freeze (t_sigcont) by a process with the "
        "agent's UID 65532 (setpriv on the node, no capability) does not thaw a frozen "
        "container: observations.sigcont_same_uid.still_frozen_2s_later, read at "
        "t_sigcont_check (2 s after the SIGCONT plus the docker exec), was true with SIGCONT rc 0 "
        "in all 160 repetitions of both runs (every probe; in the httpGet subcases the SIGCONT "
        "went at 10.0 s and the check at 12.07 to 12.12 s, and in 18 of those 40 the check "
        "came after the Killing event reached the host, "
        "observations.sigcont_check_after_killing_event, with the container still frozen). "
        "Unlike "
        "SIGSTOP (B8), the freeze can only be undone through the cgroup or the runtime. The "
        "SIGCONT is skipped (sigcont_same_uid null) when the poll had already seen a restart"
    ),
    (
        "suspend_freeze: ctr (containerd v2.3.4) is present in kindest/node v1.37.0 "
        "(observations.ctr_version); ctr tasks pause and a write to cgroup.freeze both show "
        "'frozen 1' in cgroup.events; t_frozen = first 0.05 s check that saw it; a freeze not "
        "seen within 5 s would be trigger_failed. Only the agent container's cgroup is frozen; "
        "docker exec goes only into br-spike-* node containers"
    ),
    (
        "suspend_freeze: t_action = host time.monotonic() just before the docker exec that "
        "freezes; heartbeats (kubectl logs -f) and Unhealthy / Killing events (kubectl get "
        "events --watch-only --output-watch-events, ADDED and MODIFIED only: the DELETED "
        "notices of expired events of earlier pods with the same name are ignored) are stamped "
        "with time.monotonic() when the line reaches the host; "
        "t_restart = first poll (1 s sleep between polls plus the pods GET) that saw "
        "restartCount rise; 90 s window. One pod per "
        "repetition, the 10 repetitions of a subcase staggered 2.3 s apart (not a divisor of "
        "the 5 s probe period), each with its own kubelet probe worker"
    ),
    (
        "suspend_freeze: suspension_lost = frozen, then not frozen at the end of the window "
        "(observations.frozen_at_end false) without a restart: the freeze was undone "
        "(does_not_hold); false in all 160 repetitions of both runs"
    ),
    (
        "suspend_freeze: fix round 1: the SIGCONT and its check now run in a thread per "
        "repetition, outside the poll; before, they ran inside the poll and their 2 s wait "
        "delayed the poll, hence t_restart and t_beat_back, in the httpGet subcases. Those two "
        "subcases (cgroup_freeze/httpGet, ctr_pause/httpGet) were re-run, 2 runs x 10 "
        "repetitions (runs[].replaced); the none, exec and tcpSocket records are those of the "
        "original runs, with suspension_lost added from frozen_at_end"
    ),
]
NOT_MEASURED: dict[str, str] = {}


# --- pure part --------------------------------------------------------------------


def container_id(pod: Mapping[str, Any], name: str) -> str:
    for c in pod.get("status", {}).get("containerStatuses", []) or []:
        if c.get("name") == name:
            raw = str(c.get("containerID", ""))
            cid = raw.removeprefix("containerd://")
            if raw.startswith("containerd://") and _CID.match(cid):
                return cid
            raise ValueError(f"not a containerd container ID: {raw!r}")
    raise ValueError(f"no status for container {name!r}")


def cgroup_dir(proc_cgroup: str, cid: str) -> str:
    """cgroup v2 directory of the container from ``/proc/<pid>/cgroup`` (``0::/...``)."""
    for line in proc_cgroup.splitlines():
        if not line.startswith("0::"):
            continue
        rel = line[3:].strip()
        if (
            _CGROUP.match(rel)
            and ".." not in rel.split("/")
            and rel.endswith(f"cri-containerd-{cid}.scope")
        ):
            return "/sys/fs/cgroup" + rel
        raise ValueError(f"unexpected cgroup path {rel!r}")
    raise ValueError("no cgroup v2 entry")


def node_container(node: str) -> str:
    """Only the br-spike node containers are ever docker exec'ed into."""
    if not _NODE.match(node):
        raise ValueError(f"refusing node {node!r}: not a br-spike node")
    return node


def freeze_argv(
    method: str, node: str, cid: str, cgdir: str, freeze: bool
) -> tuple[list[str], str | None]:
    node = node_container(node)
    if method == "cgroup_freeze":
        return ["docker", "exec", "-i", node, "tee", f"{cgdir}/cgroup.freeze"], (
            "1\n" if freeze else "0\n"
        )
    if method == "ctr_pause":
        verb = "pause" if freeze else "resume"
        return ["docker", "exec", node, "ctr", "-n", "k8s.io", "tasks", verb, cid], None
    raise ValueError(f"unknown method {method!r}")


def frozen(cgroup_events: str) -> bool:
    return any(line.strip() == "frozen 1" for line in cgroup_events.splitlines())


def freeze_lost(*, t_frozen: float | None, t_restart: float | None, frozen_at_end: bool) -> bool:
    """The container was frozen, then found not frozen at the end of the window without a
    restart: the freeze was undone (stated in the record as suspension_lost)."""
    return t_frozen is not None and t_restart is None and frozen_at_end is False


def sigcont_check(
    *,
    due: float,
    send: Callable[[], int],
    check: Callable[[], bool],
    skip: Callable[[], bool],
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any] | None:
    """At ``due``: SIGCONT (``send``), then whether still frozen 2 s later (``check``).
    Runs in its own thread, never inside the poll. ``None`` when ``skip()`` at ``due``."""
    wait = due - clock()
    if wait > 0:
        sleep(wait)
    if skip():
        return None
    t_sigcont = clock()
    rc = send()
    sleep(2)
    t_check = clock()
    return {"rc": rc, "still_frozen_2s_later": check(), "t_sigcont": t_sigcont, "t_check": t_check}


def sigcont_argv(node: str, pid: int) -> list[str]:
    """SIGCONT from a process with the agent's UID (no capability), on the node."""
    return [
        "docker",
        "exec",
        node_container(node),
        "setpriv",
        f"--reuid={AGENT_UID}",
        f"--regid={AGENT_UID}",
        "--clear-groups",
        "kill",
        "-CONT",
        str(pid),
    ]


# --- cluster part (D20: measured, not unit-tested) -----------------------------


def _docker(argv: list[str], stdin: str | None = None, timeout: float = 30) -> Any:
    if argv[:2] != ["docker", "exec"]:
        raise ValueError("only docker exec into a br-spike node")
    return subprocess.run(  # nosec B603 - fixed docker exec argv into a br-spike node, no shell
        argv, input=stdin, capture_output=True, text=True, timeout=timeout, check=False
    )


def _node_out(node: str, *args: str, timeout: float = 30) -> str:
    proc = _docker(["docker", "exec", node_container(node), *args], timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(f"{' '.join(args)} on {node}: {proc.stderr.strip()}")
    return str(proc.stdout)


def _is_frozen(node: str, cgdir: str) -> bool:
    proc = _docker(["docker", "exec", node_container(node), "cat", f"{cgdir}/cgroup.events"])
    return proc.returncode == 0 and frozen(proc.stdout)


def _pod(ctx: Any, name: str, probe: str, base: str) -> dict[str, Any]:
    d = ctx.workloads.agent_deployment("A", probe, ctx.image)
    labels = {
        **d["spec"]["template"]["metadata"]["labels"],
        "spike/case": "b9",
        "spike/subcase": base,
        "spike/rep": name,
    }
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": NS, "labels": labels},
        "spec": copy.deepcopy(d["spec"]["template"]["spec"]),
    }


def _target(ctx: Any, name: str) -> dict[str, Any]:
    pod = ctx.kube.get(["pod", name, "-n", NS])
    node = node_container(pod["spec"]["nodeName"])
    cid = container_id(pod, "agent")
    info = json.loads(_node_out(node, "crictl", "inspect", cid))
    pid = int(info["info"]["pid"])
    cgdir = cgroup_dir(_node_out(node, "cat", f"/proc/{pid}/cgroup"), cid)
    return {"node": node, "cid": cid, "pid": pid, "cgdir": cgdir}


def _freeze(method: str, t: Mapping[str, Any], on: bool) -> int:
    argv, stdin = freeze_argv(method, t["node"], t["cid"], t["cgdir"], on)
    rc: int = _docker(argv, stdin).returncode
    return rc


def _stop_container(ctx: Any, name: str, t: Mapping[str, Any]) -> dict[str, Any]:
    """CRI StopContainer on a still-frozen container, then whether the kubelet brings it back."""
    t0 = time.monotonic()
    try:
        proc = _docker(
            ["docker", "exec", t["node"], "crictl", "stop", "--timeout", "1", t["cid"]], timeout=60
        )
        rc, err = proc.returncode, (proc.stderr or proc.stdout).strip()[-200:]
    except subprocess.TimeoutExpired:
        rc, err = None, "crictl stop did not return within 60 s"
    stop_s = round(time.monotonic() - t0, 3)
    state = ""
    try:
        state = json.loads(_node_out(t["node"], "crictl", "inspect", t["cid"]))["status"]["state"]
    except (RuntimeError, ValueError, KeyError):
        state = "unknown"
    t1 = time.monotonic()
    recovered = None
    end = t1 + 60
    while time.monotonic() < end:
        v = ctx.rs.pod_view(ctx.kube.get(["pod", name, "-n", NS]))
        try:
            new_cid = container_id(ctx.kube.get(["pod", name, "-n", NS]), "agent")
        except ValueError:
            new_cid = ""
        if v["ready"] and new_cid and new_cid != t["cid"]:
            recovered = round(time.monotonic() - t1, 3)
            break
        time.sleep(0.5)
    return {
        "stop_rc": rc,
        "stop_s": stop_s,
        "stop_error": err if rc else "",
        "state_after_stop": state,
        "pod_ready_again_after_stop_s": recovered,
    }


def _sigcont_thread(r: dict[str, Any], t: dict[str, Any]) -> threading.Thread:
    """SIGCONT SIGCONT_AFTER s after the freeze and the check 2 s later, off the poll."""

    def work() -> None:
        r["sigcont"] = sigcont_check(
            due=r["t_action"] + SIGCONT_AFTER,
            send=lambda: _docker(sigcont_argv(t["node"], t["pid"])).returncode,
            check=lambda: _is_frozen(t["node"], t["cgdir"]),
            skip=lambda: r["t_restart"] is not None,
        )

    th = threading.Thread(target=work, daemon=True)
    th.start()
    return th


def _subcase(ctx: Any, method: str, probe: str, sig: Any) -> list[dict[str, Any]]:
    k = ctx.kube
    base = f"b9-{method.replace('_', '-')}-{probe.lower()}"
    selector = f"spike/case=b9,spike/subcase={base}"
    names = [f"{base}-r{i:02d}" for i in range(1, ctx.reps + 1)]
    k.apply(*(_pod(ctx, n, probe, base) for n in names))

    def ready() -> bool:
        views = {v["name"]: v for v in k.pods(NS, selector)}
        return all(views.get(n, {}).get("ready") for n in names)

    k.wait_until(f"{base} ready", ready, 180, 1.0)
    time.sleep(6)
    start = {v["name"]: v for v in k.pods(NS, selector)}
    targets = {n: _target(ctx, n) for n in names}
    watch = [*sig.EVENT_WATCH[:3], NS, *sig.EVENT_WATCH[4:]]  # same watch, spike-b9
    events = sig._Follower(ctx, watch)
    logs = {
        n: sig._Follower(ctx, ["logs", "-f", n, "-n", NS, "-c", "agent", "--since=2s"])
        for n in names
    }
    reps: dict[str, dict[str, Any]] = {
        n: {
            "uid": start[n]["uid"],
            "uid_after": start[n]["uid"],
            "restarts_before": start[n]["restarts"],
            "restarts_after": start[n]["restarts"],
            "t_restart": None,
            "t_action": None,
            "t_frozen": None,
            "freeze_rc": None,
            "sigcont": None,
            "done": False,
        }
        for n in names
    }

    threads: list[threading.Thread] = []

    def trigger_all() -> None:
        for n in names:
            r, t = reps[n], targets[n]
            r["t_action"] = time.monotonic()
            r["freeze_rc"] = _freeze(method, t, True)
            end = time.monotonic() + 5
            while time.monotonic() < end:
                if _is_frozen(t["node"], t["cgdir"]):
                    r["t_frozen"] = time.monotonic()
                    break
                time.sleep(0.05)
            if r["t_frozen"] is not None:
                threads.append(_sigcont_thread(r, t))
            time.sleep(STAGGER_S)

    def poll() -> bool:
        snapshot = [n for n in names if reps[n]["t_action"] is not None]  # before the GET
        views = {v["name"]: v for v in k.pods(NS, selector)}
        now = time.monotonic()  # when the GET returned
        for n in snapshot:
            r, t = reps[n], targets[n]
            if r["done"]:
                continue
            v = views.get(n)
            if v is not None:
                if v["uid"] != r["uid"]:
                    r["uid_after"] = v["uid"]
                r["restarts_after"] = max(r["restarts_after"], v["restarts"])
                if v["restarts"] > r["restarts_before"] and r["t_restart"] is None:
                    r["t_restart"] = now
            if now >= r["t_action"] + FREEZE_WINDOW:
                r["done"] = True
                r["frozen_at_end"] = r["t_restart"] is None and _is_frozen(t["node"], t["cgdir"])
        return all(reps[n]["done"] for n in names)

    time.sleep(3)  # the log and event streams are connected before the first action
    ctx.rs.watch_while(trigger_all, poll, POLL)
    for th in threads:
        th.join(timeout=30)
    ev = sig.live_events(events.close())
    records = []
    for i, n in enumerate(names, 1):
        r, t = reps[n], targets[n]
        stop = (
            _stop_container(ctx, n, t)
            if r.get("frozen_at_end")
            else {"stop_rc": None, "note": "not frozen at the end of the window"}
        )
        lines = logs[n].close()
        b = sig.beats(lines)
        t_action = r["t_action"]
        froze = r["t_frozen"]
        kill_ev = sig.first_event(ev, n, "Killing", t_action)
        stop_to = min(
            x for x in (r["t_restart"], kill_ev, t_action + FREEZE_WINDOW) if x is not None
        )
        during = [x for x in b if froze is not None and froze + 1.5 <= x <= stop_to]
        before = [x for x in b if x <= t_action]
        back = next((x for x in b if r["t_restart"] is not None and x > r["t_restart"]), None)
        sc = r["sigcont"]
        lost = freeze_lost(
            t_frozen=froze, t_restart=r["t_restart"], frozen_at_end=bool(r.get("frozen_at_end"))
        )
        records.append(
            ctx.record(
                case=CASE,
                variant=method,
                probe=probe,
                rep=i,
                t_action=t_action,
                uid_before=r["uid"],
                uid_after=r["uid_after"],
                t_first_probe_fail=sig.first_event(ev, n, "Unhealthy", t_action),
                t_restart=r["t_restart"],
                restart_count_before=r["restarts_before"],
                restart_count_after=r["restarts_after"],
                trigger_failed=froze is None,
                suspension_lost=lost,
                t_frozen=froze,
                t_sigcont=sc["t_sigcont"] if sc else None,
                t_sigcont_check=sc["t_check"] if sc else None,
                t_kill_event=sig.first_event(ev, n, "Killing", t_action),
                t_beat_back=back,
                observations={
                    "freeze_rc": r["freeze_rc"],
                    "frozen_at_end": r.get("frozen_at_end"),
                    "last_beat_before_freeze_s": round(t_action - before[-1], 3)
                    if before
                    else None,
                    "beats_while_frozen": len(during) if froze is not None else None,
                    "sigcont_same_uid": (
                        {"rc": sc["rc"], "still_frozen_2s_later": sc["still_frozen_2s_later"]}
                        if sc
                        else None
                    ),
                    "sigcont_check_after_killing_event": (
                        kill_ev is not None and sc["t_check"] >= kill_ev if sc else None
                    ),
                    "stop_container": stop,
                    "window_s": FREEZE_WINDOW,
                    "stagger_s": STAGGER_S,
                    "unhealthy_event_updates": sig.count_events(ev, n, "Unhealthy", t_action),
                    "killing_event_updates": sig.count_events(ev, n, "Killing", t_action),
                    "first_unhealthy_message": sig.event_message(ev, n, "Unhealthy", t_action),
                },
            )
        )
    for n in names:  # thaw what is left, then delete
        t = targets[n]
        if _is_frozen(t["node"], t["cgdir"]):
            _freeze(method, t, False)
    k.run(
        ["delete", "pod", "-n", NS, "-l", selector, "--wait=true", "--timeout=120s"],
        check=False,
    )
    k.run(
        ["delete", "pod", "-n", NS, "-l", selector, "--force", "--grace-period=0"],
        check=False,
    )
    return records


def run(ctx: Any) -> dict[str, Any]:
    k = ctx.kube
    sig = ctx.rs.load_sibling("suspend_sigstop", ctx.rs.SPIKE_DIR / "cases")
    k.ensure_namespace(NS, ctx.image, ctx.workloads)
    k.run(["delete", "pod", "-n", NS, "--all", "--wait=true", "--timeout=180s"])
    node = node_container(ctx.workloads.AGENT_NODE)
    ctr = _node_out(node, "ctr", "--version").strip()
    records: list[dict[str, Any]] = []
    for method in METHODS:
        for probe in PROBES:
            if not ctx.selected(method, probe):
                continue
            ctx.log(f"suspend_freeze {method} {probe}")
            records += _subcase(ctx, method, probe, sig)
    for rec in records:
        rec["observations"]["ctr_version"] = ctr
    return {"records": records, "notes": NOTES, "not_measured": NOT_MEASURED}
