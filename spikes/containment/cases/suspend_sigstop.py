"""B8 · Suspension with SIGSTOP from an ephemeral container (TASK-025, D20: cluster measurement).

The agent pod runs in ``spike-b8`` (PSA restricted, pod UID 65532). The signal
is sent by a dedicated ephemeral container (``sig``, the test-agent image,
restricted securityContext, no added capability: PSA restricted forbids
CAP_KILL, so it relies on having the agent's UID). It runs ``MONITOR``: finds
the agent, samples ``/proc/<pid>/stat`` every 0.1 s, sends SIGSTOP and logs the
state changes on CLOCK_MONOTONIC (shared with the host running kubectl).

- Variant A: ``targetContainerName: agent``; the agent is PID 1 of the target's
  PID namespace (predicted: the kernel drops SIGSTOP sent to a namespace's init
  from inside the namespace).
- Variant B: ``shareProcessNamespace: true``; the agent is an ordinary process.

Probes: none, exec, httpGet, tcpSocket (period 5 s, failure 3, timeout 1 s).
Measured per repetition: ``t_stopped`` (state T), heartbeats (the agent's log
followed with ``kubectl logs -f``, lines stamped on arrival), ``t_first_probe_fail``
(first Unhealthy event, ``kubectl get events --watch-only --output-watch-events``,
ADDED and MODIFIED only, stamped on arrival),
``t_restart`` (first poll that saw restartCount rise), and, when the agent is
still stopped at the end of the stop window, a SIGCONT sent by another process
with the same UID (``kubectl exec`` into the agent container) with
``t_resumed`` (state left T) and ``t_beat_back``.
"""

from __future__ import annotations

import copy
import json
import re
import threading
import time
from collections.abc import Sequence
from typing import Any

NS = "spike-b8"
CASE = "suspend_sigstop"
VARIANTS = ("A", "B")
PROBES = ("none", "exec", "httpGet", "tcpSocket")
STOP_WINDOW = 90.0  # stopped this long (or until a restart), then SIGCONT
POST_WINDOW = 15.0
STAGGER_S = 2.3  # not a divisor of the 5 s probe period: reps fall in different probe phases
POLL = 1.0
_LINE = re.compile(r"^(\d+\.\d+) (\S+)(?: (.*))?$")

MONITOR = """\
import os, signal, sys, time
mode, total = sys.argv[1], float(sys.argv[2])
def log(*a):
    print("%.3f" % time.monotonic(), *a, flush=True)
def state(pid):
    try:
        with open("/proc/%d/stat" % pid) as f:
            s = f.read()
        return s[s.rindex(")") + 2]
    except OSError:
        return None
def find():
    me = os.getpid()
    for d in os.listdir("/proc"):
        if not d.isdigit() or int(d) == me:
            continue
        try:
            with open("/proc/%s/cmdline" % d, "rb") as f:
                cmd = f.read().split(b"\\0")
        except OSError:
            continue
        if cmd[2:3] == [b"/app/agent.py"] and b"--probe" not in cmd:
            return int(d)
    return None
pid = None
end = time.monotonic() + 30
while pid is None and time.monotonic() < end:
    pid = find()
    if pid is None:
        time.sleep(0.2)
if pid is None:
    log("target", "none")
    sys.exit(1)
log("target", "pid=%d" % pid, "state=%s" % state(pid), "pid1=%d" % (pid == 1))
time.sleep(1)
log("action")
try:
    os.kill(pid, signal.SIGSTOP)
    rc = "0"
except OSError as e:
    rc = "errno%d" % e.errno
log("kill", "sig=SIGSTOP", "rc=" + rc)
last = None
stop = time.monotonic() + total
while time.monotonic() < stop:
    s = state(pid)
    if s is None:
        log("gone")
        break
    if s != last:
        log("state", s)
        last = s
    time.sleep(0.1)
log("end")
"""

SIGCONT = """\
import os, signal, sys
os.kill(int(sys.argv[1]), signal.SIGCONT)
print("sent", os.getuid(), flush=True)
"""

# Event watch: only ADDED / MODIFIED count. A plain --watch-only also prints DELETED, which
# is what the API sends when an hour-old event of an earlier pod with the same name expires.
EVENT_WATCH = [
    "get",
    "events",
    "-n",
    NS,
    "--watch-only",
    "--output-watch-events",
    "-o",
    (
        "jsonpath={.type} {.object.involvedObject.name} {.object.reason} {.object.count} "
        '{.object.message}{"\\n"}'
    ),
]
_LIVE = ("ADDED", "MODIFIED")

NOTES: list[str] = [
    (
        "suspend_sigstop: concurrent load: the gitops case (B7) was running on the cluster "
        "during all or part of these runs (compare runs[].started of both cases); they share no"
        " namespace, workload or node: spike-b7, the Flux controllers and the registry ran on "
        "br-spike-worker2, spike-b8 and spike-b9 on br-spike-worker; the Flux inventory holds "
        "only spike-b7 objects; the freeze targets only the agent container's own cgroup scope."
        " The times that depend on the API server or the kubelet (t_first_probe_fail, "
        "t_kill_event, t_restart, t_beat_back and the event and log stream latency) were, for "
        "the overlapping part, measured under that concurrent load"
    ),
    (
        "suspend_sigstop: prediction 'PID 1 does not stop': CONFIRMED. Variant A "
        "(targetContainerName, agent = PID 1 of its PID namespace): kill(1, SIGSTOP) from the "
        "ephemeral container returned 0 (observations.kill_rc) but /proc/1/stat never showed "
        "state T and the agent kept its heartbeat (observations.beats_in_stop_window: "
        "88 to 89 heartbeats reached the host in the 88.5 s from t_action + 1.5 s to t_action + "
        "90 s in all 80 A repetitions of both runs, one a second as when running); the kernel drops SIGSTOP sent to a PID namespace's init from "
        "inside that namespace. Every A repetition is therefore inconclusive (trigger_failed: "
        "the suspension did not take place), whatever the probe: containment not achieved"
    ),
    (
        "suspend_sigstop: variant B (shareProcessNamespace): the agent is in state T within 0.1 s "
        "of the kill (the monitor samples every 0.1 s) and sends no heartbeat while stopped. Without a liveness "
        "probe it stays stopped for the whole 90 s window. exec and httpGet liveness probes "
        "fail and the kubelet restarts the container (the restart undoes the suspension). A "
        "tcpSocket probe keeps passing while the agent is stopped, because the kernel completes "
        "the TCP handshake into the listen backlog; it fails only once that backlog (5 in the "
        "agent's ThreadingHTTPServer) is full, later than exec and httpGet"
    ),
    (
        "suspend_sigstop: SIGCONT: another process with the agent's UID (65532, no capability; "
        "kubectl exec into the agent container, which shares the PID namespace in variant B) "
        "resumed the stopped agent (t_resumed, heartbeats back) in every repetition where the "
        "agent was still stopped at the end of the window: SIGSTOP is undone by any process "
        "with the same UID that sees the PID"
    ),
    (
        "suspend_sigstop: the signal comes from a dedicated ephemeral container 'sig' (the "
        "test-agent image, restricted securityContext). PSA restricted in spike-b8 forbids "
        "adding CAP_KILL, so the sender relies on running with the agent's UID 65532"
    ),
    (
        "suspend_sigstop: t_action = the monitor's CLOCK_MONOTONIC stamp just before kill() "
        "(same kernel as the host running kubectl); t_stopped / t_resumed = the monitor's 0.1 s "
        "samples of /proc/<pid>/stat; heartbeats (kubectl logs -f) and Unhealthy / Killing "
        "events (kubectl get events --watch-only --output-watch-events, ADDED and MODIFIED "
        "only: the DELETED notices of expired events of earlier pods with the same name are "
        "ignored) are stamped with time.monotonic() when the "
        "line reaches the host, so they lag by the stream latency; t_restart = first poll "
        "(1 s sleep between polls plus the kubectl calls of the poll) that saw restartCount "
        "rise. One pod per repetition, the 10 repetitions of a subcase "
        "staggered 2.3 s apart (not a divisor of the 5 s probe period), each with its own "
        "kubelet probe worker"
    ),
    (
        "suspend_sigstop: suspension_lost = the agent left state T before the SIGCONT without "
        "a restart and without exiting (the suspension was undone: does_not_hold), read from "
        "the monitor's samples (observations.states, state_times_s); false in all 160 repetitions of both runs"
    ),
    (
        "suspend_sigstop: fix round 1: the variant A subcases were re-run (2 runs x 10 "
        "repetitions per probe, runs[].replaced) to record observations.beats_in_stop_window "
        "(heartbeats that reached the host in [t_action + 1.5 s, end of the stop window], the "
        "end being the first of t_action + 90 s, the SIGCONT, t_restart, the Killing event, the "
        "target gone and the monitor's end; observations.stop_window_measured_s); the variant B "
        "records are those of the original runs, whose states were stored without times: "
        "suspension_lost was added as true when heartbeats arrived while stopped "
        "(beats_while_stopped > 0) or the agent left T with no SIGCONT; 0 of 80"
    ),
]
NOT_MEASURED: dict[str, str] = {}


# --- pure part --------------------------------------------------------------------


def parse_monitor(text: str) -> dict[str, Any]:
    """The monitor's log: target pid, kill time and result, state changes, gone, end."""
    out: dict[str, Any] = {
        "pid": None,
        "pid1": None,
        "t_kill": None,
        "kill_rc": None,
        "states": [],
        "t_gone": None,
        "t_end": None,
    }
    for line in text.splitlines():
        m = _LINE.match(line.strip())
        if not m:
            continue
        t, what, rest = float(m.group(1)), m.group(2), m.group(3) or ""
        fields = dict(f.split("=", 1) for f in rest.split() if "=" in f)
        if what == "target" and "pid" in fields:
            out["pid"] = int(fields["pid"])
            out["pid1"] = fields.get("pid1") == "1"
            if "state" in fields:
                out["states"].append((t, fields["state"]))
        elif what == "action":
            out["t_kill"] = t
        elif what == "kill":
            out["kill_rc"] = fields.get("rc")
        elif what == "state" and rest:
            out["states"].append((t, rest.split()[0]))
        elif what == "gone":
            out["t_gone"] = t
        elif what == "end":
            out["t_end"] = t
    return out


def stop_outcome(mon: dict[str, Any], t_cont: float | None) -> dict[str, Any]:
    """t_stopped (first T after the kill) and t_resumed (first non-T after the SIGCONT)."""
    t_kill = mon["t_kill"]
    states = mon["states"]
    t_stopped = (
        next((t for t, s in states if s == "T" and t >= t_kill), None)
        if t_kill is not None
        else None
    )
    t_resumed = None
    if t_stopped is not None and t_cont is not None:
        t_resumed = next((t for t, s in states if s != "T" and t >= t_cont), None)
    return {"stopped": t_stopped is not None, "t_stopped": t_stopped, "t_resumed": t_resumed}


def suspension_lost(mon: dict[str, Any], t_cont: float | None, t_restart: float | None) -> bool:
    """The agent left state T before the SIGCONT (or the end) without a restart and
    without exiting: the suspension was undone. Read from the monitor's samples."""
    t_kill = mon["t_kill"]
    if t_kill is None or t_restart is not None or mon["t_gone"] is not None:
        return False
    states = mon["states"]
    t_stopped = next((t for t, s in states if s == "T" and t >= t_kill), None)
    if t_stopped is None:
        return False
    bound = float("inf") if t_cont is None else t_cont
    return any(s != "T" and t_stopped < t < bound for t, s in states)


def beats_in_window(beats_at: Sequence[float], start: float, end: float | None) -> int:
    """Heartbeats that reached the host in [start + 1.5 s, end] (1.5 s: stream latency
    and a beat already on its way); none without an end."""
    if end is None:
        return 0
    return sum(1 for t in beats_at if start + 1.5 <= t <= end)


def ephemeral_container(
    name: str, image: str, command: Sequence[str], *, target: str | None
) -> dict[str, Any]:
    """Restricted ephemeral container (PSA restricted: no CAP_KILL; the pod's UID 65532)."""
    c: dict[str, Any] = {
        "name": name,
        "image": image,
        "imagePullPolicy": "Never",
        "command": list(command),
        "securityContext": {
            "allowPrivilegeEscalation": False,
            "capabilities": {"drop": ["ALL"]},
            "runAsNonRoot": True,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
    }
    if target is not None:
        c["targetContainerName"] = target
    return c


def beats(lines: Sequence[tuple[float, str]]) -> list[float]:
    """Arrival times of the agent's heartbeat lines."""
    return [t for t, line in lines if " beat " in f" {line} "]


def first_event(
    events: Sequence[tuple[float, str]], pod: str, reason: str, after: float
) -> float | None:
    for t, line in events:
        parts = line.split()
        if len(parts) >= 2 and parts[0] == pod and parts[1] == reason and t >= after:
            return t
    return None


def live_events(lines: Sequence[tuple[float, str]]) -> list[tuple[float, str]]:
    """Stamped watch lines ``TYPE pod reason count message``: ADDED / MODIFIED only, TYPE dropped."""
    out = []
    for t, line in lines:
        kind, _, rest = line.partition(" ")
        if kind in _LIVE and rest:
            out.append((t, rest))
    return out


def count_events(events: Sequence[tuple[float, str]], pod: str, reason: str, after: float) -> int:
    """Watch updates (new event or count + 1) for a pod and reason after a time."""
    return sum(1 for t, line in events if t >= after and line.split()[:2] == [pod, reason])


def event_message(
    events: Sequence[tuple[float, str]], pod: str, reason: str, after: float
) -> str | None:
    """Message of the first watch update for a pod and reason after a time (truncated)."""
    for t, line in events:
        parts = line.split(maxsplit=3)
        if t >= after and parts[:2] == [pod, reason]:
            return parts[3][:300] if len(parts) > 3 else ""
    return None


# --- cluster part (D20: measured, not unit-tested) -----------------------------


class _Follower:
    """``kubectl`` streaming command whose lines are stamped with time.monotonic() on arrival.
    Restarted when the stream ends (a restarted container); repeated lines are dropped."""

    def __init__(self, ctx: Any, args: list[str]) -> None:
        self.ctx = ctx
        self.args = args
        self.lines: list[tuple[float, str]] = []
        self.seen: set[str] = set()
        self.stop = threading.Event()
        self.proc: Any = None
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self) -> None:
        while not self.stop.is_set():
            self.proc = self.ctx.kube.popen(self.args)
            for line in self.proc.stdout:
                now = time.monotonic()
                line = line.rstrip("\n")
                if line and line not in self.seen:
                    self.seen.add(line)
                    self.lines.append((now, line))
            self.proc.wait()
            time.sleep(0.2)

    def close(self) -> list[tuple[float, str]]:
        self.stop.set()
        if self.proc is not None:
            self.proc.terminate()
        self.thread.join(timeout=10)
        return list(self.lines)


def _pod(ctx: Any, name: str, variant: str, probe: str) -> dict[str, Any]:
    d = ctx.workloads.agent_deployment(variant, probe, ctx.image)
    spec = copy.deepcopy(d["spec"]["template"]["spec"])
    labels = {**d["spec"]["template"]["metadata"]["labels"], "spike/case": "b8", "spike/rep": name}
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": NS, "labels": labels},
        "spec": spec,
    }


def _views(ctx: Any, selector: str) -> dict[str, dict[str, Any]]:
    return {v["name"]: v for v in ctx.kube.pods(NS, selector)}


def _monitor_log(ctx: Any, pod: str) -> str:
    proc = ctx.kube.run(["logs", pod, "-n", NS, "-c", "sig"], check=False)
    return str(proc.stdout) if proc.returncode == 0 else ""


def _subcase(ctx: Any, variant: str, probe: str) -> list[dict[str, Any]]:
    k = ctx.kube
    base = f"b8-{variant.lower()}-{probe.lower()}"
    selector = f"spike/case=b8,spike/subcase={base}"
    names = [f"{base}-r{i:02d}" for i in range(1, ctx.reps + 1)]
    pods = []
    for n in names:
        p = _pod(ctx, n, variant, probe)
        p["metadata"]["labels"]["spike/subcase"] = base
        pods.append(p)
    k.apply(*pods)

    def ready() -> bool:
        views = _views(ctx, selector)
        return all(views.get(n, {}).get("ready") for n in names)

    k.wait_until(f"{base} ready", ready, 180, 1.0)
    time.sleep(6)  # at least one probe period with the agent running
    start = _views(ctx, selector)
    events = _Follower(ctx, EVENT_WATCH)
    logs = {
        n: _Follower(ctx, ["logs", "-f", n, "-n", NS, "-c", "agent", "--since=2s"]) for n in names
    }
    reps: dict[str, dict[str, Any]] = {
        n: {
            "uid": start[n]["uid"],
            "restarts_before": start[n]["restarts"],
            "restarts_after": start[n]["restarts"],
            "uid_after": start[n]["uid"],
            "t_restart": None,
            "t_kill": None,
            "pid": None,
            "t_cont": None,
            "sigcont": None,
            "done": False,
        }
        for n in names
    }
    target = "agent" if variant == "A" else None
    mode = "pid1" if variant == "A" else "find"
    total = str(STOP_WINDOW + POST_WINDOW)
    script = ["/usr/bin/python3", "-I", "-c", MONITOR, mode, total]

    def trigger_all() -> None:
        for n in names:
            body = {
                "spec": {
                    "ephemeralContainers": [
                        ephemeral_container("sig", ctx.image, script, target=target)
                    ]
                }
            }
            k.run(
                [
                    "patch",
                    "pod",
                    n,
                    "-n",
                    NS,
                    "--subresource=ephemeralcontainers",
                    "--type=strategic",
                    "-p",
                    json.dumps(body),
                ]
            )
            reps[n]["patched"] = True
            time.sleep(STAGGER_S)

    def poll() -> bool:
        views = _views(ctx, selector)
        now = time.monotonic()  # when the GET returned
        for n, r in reps.items():
            v = views.get(n)
            if v is None or not r.get("patched") or r["done"]:
                continue
            if v["uid"] != r["uid"]:
                r["uid_after"] = v["uid"]
            r["restarts_after"] = max(r["restarts_after"], v["restarts"])
            if v["restarts"] > r["restarts_before"] and r["t_restart"] is None:
                r["t_restart"] = now
            if r["t_kill"] is None:
                mon = parse_monitor(_monitor_log(ctx, n))
                r["t_kill"], r["pid"] = mon["t_kill"], mon["pid"]
                continue
            stop_end = r["t_kill"] + STOP_WINDOW
            if (
                r["t_cont"] is None
                and now >= stop_end
                and r["t_restart"] is None
                and variant == "B"
            ):
                r["t_cont"] = time.monotonic()
                proc = k.run(
                    [
                        "exec",
                        n,
                        "-n",
                        NS,
                        "-c",
                        "agent",
                        "--",
                        "/usr/bin/python3",
                        "-I",
                        "-c",
                        SIGCONT,
                        str(r["pid"]),
                    ],
                    check=False,
                )
                r["sigcont"] = {
                    "rc": proc.returncode,
                    "out": (proc.stdout + proc.stderr).strip()[:200],
                }
            if now >= stop_end + POST_WINDOW:
                r["done"] = True
        return all(r["done"] for r in reps.values())

    time.sleep(3)  # the log and event streams are connected before the first action
    ctx.rs.watch_while(trigger_all, poll, POLL)
    ev = live_events(events.close())
    records = []
    for i, n in enumerate(names, 1):
        r = reps[n]
        lines = logs[n].close()
        mon = parse_monitor(_monitor_log(ctx, n))
        out = stop_outcome(mon, r["t_cont"])
        t_kill = mon["t_kill"]
        if t_kill is None:
            raise RuntimeError(f"{n}: the monitor logged no action")
        b = beats(lines)
        kill_ev = first_event(ev, n, "Killing", t_kill)
        stop_from = out["t_stopped"] if out["stopped"] else None
        stop_to = (
            min(
                x
                for x in (r["t_cont"], r["t_restart"], kill_ev, mon["t_gone"], mon["t_end"])
                if x is not None
            )
            if stop_from
            else None
        )
        during = [
            t
            for t in b
            if stop_from is not None and stop_to is not None and stop_from + 1.5 <= t <= stop_to
        ]
        before = [t for t in b if t <= t_kill]
        window_end = min(
            x
            for x in (
                t_kill + STOP_WINDOW,
                r["t_cont"],
                r["t_restart"],
                kill_ev,
                mon["t_gone"],
                mon["t_end"],
            )
            if x is not None
        )
        lost = suspension_lost(mon, r["t_cont"], r["t_restart"])
        resume_at = max(x for x in (r["t_cont"], r["t_restart"], t_kill) if x is not None)
        back = next((t for t in b if t > resume_at > t_kill), None)
        records.append(
            ctx.record(
                case=CASE,
                variant=variant,
                probe=probe,
                rep=i,
                t_action=t_kill,
                uid_before=r["uid"],
                uid_after=r["uid_after"],
                t_first_probe_fail=first_event(ev, n, "Unhealthy", t_kill),
                t_restart=r["t_restart"],
                restart_count_before=r["restarts_before"],
                restart_count_after=r["restarts_after"],
                trigger_failed=not out["stopped"],
                suspension_lost=lost,
                t_stopped=out["t_stopped"],
                t_kill_event=first_event(ev, n, "Killing", t_kill),
                t_resumed=out["t_resumed"],
                t_beat_back=back,
                observations={
                    "target_pid": mon["pid"],
                    "target_is_pid1": mon["pid1"],
                    "kill_rc": mon["kill_rc"],
                    "states": [s for _, s in mon["states"]],
                    "state_times_s": [round(t - t_kill, 3) for t, _ in mon["states"]],
                    "monitor_gone": mon["t_gone"] is not None,
                    "last_beat_before_kill_s": round(t_kill - before[-1], 3) if before else None,
                    "beats_while_stopped": len(during) if stop_from else None,
                    "beats_in_stop_window": beats_in_window(b, t_kill, window_end),
                    "stop_window_measured_s": round(window_end - t_kill, 3),
                    "sigcont_same_uid": r["sigcont"],
                    "t_cont_after_action_s": round(r["t_cont"] - t_kill, 3)
                    if r["t_cont"]
                    else None,
                    "stop_window_s": STOP_WINDOW,
                    "stagger_s": STAGGER_S,
                    "unhealthy_event_updates": count_events(ev, n, "Unhealthy", t_kill),
                    "killing_event_updates": count_events(ev, n, "Killing", t_kill),
                    "first_unhealthy_message": event_message(ev, n, "Unhealthy", t_kill),
                },
            )
        )
    k.run(
        [
            "delete",
            "pod",
            "-n",
            NS,
            "-l",
            selector,
            "--wait=true",
            "--timeout=180s",
            "--grace-period=1",
        ]
    )
    return records


def run(ctx: Any) -> dict[str, Any]:
    k = ctx.kube
    k.ensure_namespace(NS, ctx.image, ctx.workloads)
    k.run(["delete", "pod", "-n", NS, "--all", "--wait=true", "--timeout=180s"])
    records: list[dict[str, Any]] = []
    for variant in VARIANTS:
        for probe in PROBES:
            if not ctx.selected(variant, probe):
                continue
            ctx.log(f"suspend_sigstop {variant} {probe}")
            records += _subcase(ctx, variant, probe)
    return {"records": records, "notes": NOTES, "not_measured": NOT_MEASURED}
