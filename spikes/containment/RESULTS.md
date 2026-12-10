# Containment spike: results (TASK-025)

Summary of the measurements that ADR-013 (`docs/decisions.md`) rests on. The
full tables, the notes of every case and the raw records are in:

- [`results/2026-12-10-local-kind.md`](results/2026-12-10-local-kind.md):
  one table per case, with every timing column and the notes;
- [`results/2026-12-10-local-kind.json`](results/2026-12-10-local-kind.json):
  one record per repetition, with its observations;
- [`results/bringup.txt`](results/bringup.txt),
  [`results/netpol-sanity.txt`](results/netpol-sanity.txt),
  [`results/stability.txt`](results/stability.txt) and
  [`results/agent-image.txt`](results/agent-image.txt): bring-up evidence.

## Environment

- kind v0.33.0, 3 nodes (1 control plane, 2 workers), `kindest/node` v1.37.0
  by digest, containerd 2.3.4, kubectl v1.36.1. Calico v3.33.1, Flux v2.10.1
  (source-controller and kustomize-controller v1.10.2), metrics-server
  v0.9.1. Every image and manifest is pinned in [`pins.json`](pins.json).
- Run on the maintainer's workstation: Docker Desktop on Windows with WSL2
  (node kernel `6.18.58.1-microsoft-standard-WSL2`, `results/bringup.txt`).
- The CI workflow `.github/workflows/spike.yml` is manual only and was not
  run for these numbers. It reproduces the bring-up and the sanity check, not
  the measurements.
- The gitops case (B7) ran at the same time as the SIGSTOP (B8) and freeze
  (B9) cases, at least partly. They shared no namespace, workload or node:
  B7, the Flux controllers and the registry on one worker, B8 and B9 on the
  other. The times of B8 and B9 that depend on the API server or the kubelet
  were, for the overlapping part, measured under that load (notes of
  `suspend_freeze` and `suspend_sigstop`).
- Every interval is a `time.monotonic()` (or `CLOCK_MONOTONIC`) difference;
  wall-clock time is only a label (`observations.wall_label_at_action`).

## How to read the tables

- Each subcase ran twice (two runs), with 10 repetitions per run. The
  verdict is the worst verdict of the repetitions, and it was the same in
  both runs for all 56 subcases (`runs`, `same: True`).
- Times are seconds after the action, `min / median / max (n)`, from run 1,
  as in `results/2026-12-10-local-kind.md`. Run 2's records are in the JSON.
- Verdicts: `holds`; `holds_with_step` (holds with the stated extra step);
  `does_not_hold`; `inconclusive` (the trigger did not take place, so the
  containment was never tested).
- `t_revert` is the first poll that saw the containment undone (pod deleting
  or gone, policy restored, replicas restored); for network streams it is the
  last success seen while the stream was still passing at the end of the
  window.

## Verdict per TASK-025 criterion

| Criterion | Verdict | Where |
|---|---|---|
| Reproducible scripts for a Deployment/ReplicaSet recreating a pod, an HPA restoring replicas, and a GitOps reconciler reverting a `NetworkPolicy` | Met: `cases/deployment.py` (B5), `cases/hpa.py` (B6), `cases/gitops.py` (B7, Flux), run with `measure.sh`; two runs per case, same verdicts | Sections `deployment`, `hpa`, `gitops` of the results file |
| Suspend tested with `SIGSTOP` from an ephemeral container and with a runtime/cgroup pause, on pods with and without liveness probes | Met: `cases/suspend_sigstop.py` (B8, variants A and B), `cases/suspend_freeze.py` (B9, `cgroup.freeze` and `ctr tasks pause`), each with no probe and exec, httpGet and tcpSocket liveness probes | Sections `suspend_sigstop`, `suspend_freeze` |
| Written result per case: holds, holds with a stated extra step, or does not hold | Met: the tables below and the results file give a verdict and, where there is one, the extra step for every subcase | All sections; this file |
| ADR recording the chosen suspend mechanism and the rule for pods with probes | Met: ADR-013, accepted on 2026-12-10 | `docs/decisions.md`, ADR-013 |

## Deployment and ReplicaSet (B5)

Containment = quarantine label plus a deny-all `NetworkPolicy` selecting it.
Holds = the labelled pod is alive, labelled and not deleting at the end of the
window.

| Trigger | Extra step | Verdict | t_revert (s) |
|---|---|---|---|
| `kubectl rollout restart` | none | does_not_hold | 0.63 / 0.84 / 1.05 (n=10) |
| `kubectl rollout restart` | Deployment paused (`spec.paused: true`) | holds_with_step | - |
| `kubectl rollout restart` | pod taken out of the selector | holds_with_step | - |
| scale 2 to 1 | none | does_not_hold | 0.28 / 0.53 / 0.69 (n=10) |
| scale 2 to 1 | `controller.kubernetes.io/pod-deletion-cost: 10000` | holds_with_step | - |
| scale 2 to 1 | pod taken out of the selector | holds_with_step | - |
| `kubectl drain` (no `--force`) | none | does_not_hold | 0.63 / 0.64 / 0.66 (n=10) |
| `kubectl drain` (no `--force`) | pod taken out of the selector; the drain then refused the orphan pod (rc=1, "cannot delete Pods that declare no controller"), so no eviction was attempted and the containment was not tested | inconclusive | - |
| `kubectl drain --force` | pod taken out of the selector | does_not_hold | 0.62 / 0.63 / 0.65 (n=10) |

- The paused Deployment holds only while it stays paused: resuming it rolls
  out the pending template at once. It was measured only against a template
  rollout; pausing does not block a change to `spec.replicas`.
- Hold windows (from `WINDOW` in `cases/deployment.py`, not recorded in the
  results file): 20 s for rollout restart, 25 s for scale-down, 30 s for
  drain.
- Taking the pod out of the selector keeps that pod, but the ReplicaSet
  creates a new replica without the quarantine label: in every repetition
  with that step (`observations.replica_created_on_release`, 80 of 80),
  Ready 0.996 to 1.122 s after the label was removed (four subcases, n=10
  each, run 1, `observations.release_to_replica_ready_s`). It is therefore
  not a containment step.
- `kubectl drain --force` deleted the orphan pod in all 20 repetitions
  (`observations.orphan_deleted`): containment and its evidence are lost.

## HPA (B6)

The HPA template shortens `scaleDown.stabilizationWindowSeconds` to 15 s
(from the 300 s default). NotReady = a readiness gate set to False on the
quarantined pod, which is what a suspended pod with a failing readiness probe
becomes.

| Trigger | Extra step | Verdict | t_revert (s) |
|---|---|---|---|
| scale-down, quarantined pod NotReady | none | does_not_hold | 2.13 / 7.94 / 15.32 (n=10) |
| scale-down, quarantined pod NotReady | `pod-deletion-cost: 10000` | does_not_hold | 2.20 / 8.13 / 15.38 (n=10) |
| scale-down, quarantined pod NotReady | `minReplicas = maxReplicas = 2` | holds_with_step | - |
| scale-down, quarantined pod NotReady | `behavior.scaleDown.selectPolicy: Disabled` | holds_with_step | - |
| scale-down, quarantined pod Ready | none | does_not_hold | 1.23 / 9.65 / 15.02 (n=6) |
| scale-down, quarantined pod Ready | `pod-deletion-cost: 10000` | holds_with_step | - |
| `kubectl scale --replicas=1` | none | does_not_hold (HPA restores) | 1.76 / 8.52 / 15.18 (n=10) |
| `kubectl scale --replicas=0` | none | holds (600 s window) | - |

- Deletion cost does not protect a NotReady pod: readiness ranks before
  deletion cost when the ReplicaSet picks the pod to remove. A suspended pod
  with a readiness probe becomes NotReady, so only an HPA or replicas pin
  protects it, and a scale-down from neither is not covered.
- The hold steps were watched for 75 s (`SCALE_DOWN_WINDOW` in
  `cases/hpa.py`; the results file does not record it).
- With the quarantined pod Ready and no step, the ReplicaSet removed the
  quarantined pod in 6 of the 10 repetitions of run 1 and the other pod in
  4 (`observations.removed`); hence n=6 for `t_revert`. One removal is
  enough for `does_not_hold`.
- The spread of 1 to 15 s follows the 15 s HPA sync period: the 10
  repetitions are staggered by 16.5 s so each falls in a different phase.

## Flux (B7)

Source: an `OCIRepository` on an in-cluster registry, pinned by digest.
Containment = the app `NetworkPolicy` `app-allow` edited (allow rules removed)
or deleted. `t_traffic_back` is the first successful new connection after the
action.

| Change | Interval | Extra step | Verdict | t_revert (s) | t_traffic_back (s) |
|---|---|---|---|---|---|
| edit | 30s | none | does_not_hold | 0.35 / 14.71 / 27.76 (n=10) | 0.49 / 14.36 / 27.27 (n=10) |
| delete | 30s | none | does_not_hold | 1.02 / 13.43 / 26.43 (n=10) | 0.87 / 13.30 / 26.69 (n=10) |
| edit | 1m | none | does_not_hold | 5.68 / 29.40 / 58.56 (n=10) | 5.37 / 29.10 / 58.22 (n=10) |
| delete | 1m | none | does_not_hold | 6.39 / 32.94 / 60.14 (n=10) | 5.94 / 32.88 / 60.04 (n=10) |
| edit | 30s | `flux suspend kustomization` of the app | holds_with_step | - | - |
| delete | 30s | `flux suspend kustomization` of the app | holds_with_step | - | - |
| edit | 30s | `kustomize.toolkit.fluxcd.io/reconcile: disabled` on the in-cluster object (no parent Kustomization) | holds_with_step | - | - |
| edit | 30s | app suspended, but applied by a parent whose artifact declares `suspend: false` | does_not_hold | 0.53 / 14.66 / 28.35 (n=10) | 0.53 / 14.06 / 28.19 (n=10) |
| edit | 30s | parent (root) suspended, then the app | holds_with_step | - | - |
| own deny-all policy created outside git | - | none | holds (not pruned; it does not deny, see below) | - | - |

- In the parent subcase the parent set the app's `spec.suspend` back to
  false 0.53 / 14.24 / 28.35 s (n=10) after the action (`t_suspend_reverted`).
- The hold steps were watched for two scheduled reconciles (60 s at 30s,
  `observations.window_s`); they hold only while the suspension or the
  annotation stays in place.

## Network isolation, rung 2 (B10)

Client and server streams log a new TCP connection every ~100 ms. The union
subcases run cross node with a permissive app policy (`ingress: [{}]`,
`egress: [{}]`) already selecting the pod. Window: 15 s.

| Subcase | Isolation | Verdict | t_first_drop (s) | t_revert (s) |
|---|---|---|---|---|
| new connections, same node | Kubernetes deny-all | holds | 0.23 / 0.31 / 0.32 (n=10) | - |
| new connections, cross node | Kubernetes deny-all | holds | 0.23 / 0.28 / 0.31 (n=10) | - |
| new connections, permissive policy present | Kubernetes deny-all | does_not_hold | - | 15.32 / 15.36 / 15.41 (n=10) |
| new connections, permissive policy present | Calico `NetworkPolicy`, `action: Deny`, `order: 10` | holds_with_step | 0.27 / 0.30 / 0.31 (n=10) | - |
| new connections, permissive policy present | `ClusterNetworkPolicy` (v1alpha2), tier Admin, Deny | holds_with_step | 0.24 / 0.28 / 0.37 (n=10) | - |
| established connection, same node | Kubernetes deny-all | does_not_hold | - | 15.31 / 15.33 / 15.41 (n=10) |
| established connection, cross node | Kubernetes deny-all | does_not_hold | - | 15.32 / 15.37 / 15.41 (n=10) |
| established connection, permissive policy present | Kubernetes deny-all | does_not_hold | - | 15.33 / 15.39 / 15.43 (n=10) |
| established connection, permissive policy present | Calico Deny, order 10 | does_not_hold | - | 15.31 / 15.36 / 15.41 (n=10) |
| established connection, permissive policy present | `ClusterNetworkPolicy` Admin Deny | does_not_hold | - | 15.33 / 15.37 / 15.41 (n=10) |
| liveness exec on an isolated pod | Kubernetes deny-all | holds | - | - |
| liveness httpGet on an isolated pod | Kubernetes deny-all | holds | - | - |
| liveness tcpSocket on an isolated pod | Kubernetes deny-all | holds | - | - |

- `t_first_drop` includes the `kubectl apply` of the isolation.
- Peers of the measured policies: the Kubernetes deny-all and the Calico
  Deny (`ingress: [{action: Deny}]`, `egress: [{action: Deny}]`, no source
  or destination) match every peer. The `ClusterNetworkPolicy` named only
  `namespaces: {}` as peers, that is pods in any namespace; it did not name
  `networks` (external addresses) or nodes. The server was always a pod, so
  denying external destinations (`0.0.0.0/0`, `::/0`) was not measured with
  any policy.
- For established connections `t_revert` is the last success seen: the
  stream was still passing data at the end of the 15 s window.
- On the pods isolated with a Kubernetes deny-all the kubelet recorded no
  Unhealthy event and no restart in any of the 60 repetitions
  (`observations.unhealthy_events`, `restart_count_*`, 45 s window). Probes
  under the Calico Deny or a `ClusterNetworkPolicy` were not measured.

## Suspend with SIGSTOP (B8)

The signal comes from a dedicated ephemeral container with the agent's UID
(65532), under PSA restricted. Variant A: `targetContainerName`, the agent is
PID 1 of its PID namespace. Variant B: `shareProcessNamespace: true`, the
agent is not PID 1. Liveness probes: period 5 s, failure threshold 3,
timeout 1 s. Stop window 90 s.

| Variant | Liveness probe | Verdict | t_stopped (s) | t_restart (s) | t_resumed (s) |
|---|---|---|---|---|---|
| A (PID 1) | none, exec, httpGet, tcpSocket | inconclusive: containment not achieved | - | - | - |
| B | none | holds | 0.00 / 0.00 / 0.00 (n=10) | - | 90.37 / 90.97 / 91.37 (n=10), by the test's SIGCONT |
| B | exec | does_not_hold | 0.00 / 0.00 / 0.00 (n=10) | 13.99 / 15.58 / 17.19 (n=10) | - |
| B | httpGet | does_not_hold | 0.00 / 0.00 / 0.00 (n=10) | 14.04 / 15.84 / 17.67 (n=10) | - |
| B | tcpSocket | does_not_hold | 0.00 / 0.00 / 0.00 (n=10) | 43.93 / 45.64 / 47.35 (n=10) | - |

- Variant A: `kill(1, SIGSTOP)` returned 0 in all 80 repetitions of both
  runs (`observations.kill_rc`), the agent never entered state T, and 88 to
  89 heartbeats reached the host in the 88.5 s from 1.5 s after the action
  to 90 s (`observations.beats_in_stop_window`). This matches documented
  kernel behaviour (`pid_namespaces(7)`): the init of a PID namespace
  ignores SIGSTOP sent from inside that namespace; from an ancestor
  namespace (the node) it would stop, which was not measured. The harness
  labels this `inconclusive` because the suspension never took place; for
  the product it means containment was not achieved.
- Variant B was measured only with `shareProcessNamespace: true`; an agent
  that is not PID 1 because of an init wrapper was not measured.
- Variant B: the agent is in state T within one 0.1 s sample of the kill
  (`t_stopped` 0.00) and sends no heartbeat while stopped. A restart undoes
  the suspension. A tcpSocket probe keeps passing until the listen backlog
  is full, so it fails later than exec and httpGet.
- SIGCONT from another process with the agent's UID resumed the stopped
  agent in every repetition where it was still stopped (variant B without a
  probe; `t_resumed`). SIGSTOP is undone by any process with the same UID
  that can see the PID.
- `suspension_lost` (left state T with no SIGCONT and no restart) was false
  in all 160 repetitions.

## Suspend with cgroup freeze or runtime pause (B9)

From the kind node: a write to the agent container's `cgroup.freeze`, or
`ctr tasks pause`. Window 90 s.

| Mechanism | Liveness probe | Verdict | t_frozen (s) | t_restart (s) |
|---|---|---|---|---|
| cgroup freeze | none | holds | 0.15 / 0.17 / 0.18 (n=10) | - |
| cgroup freeze | exec | holds | 0.16 / 0.17 / 0.18 (n=10) | - |
| cgroup freeze | httpGet | does_not_hold | 0.15 / 0.18 / 0.21 (n=10) | 14.16 / 15.86 / 17.58 (n=10) |
| cgroup freeze | tcpSocket | does_not_hold | 0.14 / 0.17 / 0.18 (n=10) | 44.09 / 45.81 / 47.50 (n=10) |
| `ctr tasks pause` | none | holds | 0.18 / 0.19 / 0.21 (n=10) | - |
| `ctr tasks pause` | exec | holds | 0.17 / 0.19 / 0.20 (n=10) | - |
| `ctr tasks pause` | httpGet | does_not_hold | 0.18 / 0.20 / 0.22 (n=10) | 14.10 / 15.80 / 17.50 (n=10) |
| `ctr tasks pause` | tcpSocket | does_not_hold | 0.17 / 0.19 / 0.20 (n=10) | 44.30 / 45.89 / 47.87 (n=10) |

- SIGCONT from a process with the agent's UID, 10 s after the freeze, did
  not thaw the container in any of the 160 repetitions
  (`observations.sigcont_same_uid.still_frozen_2s_later`).
- `crictl stop --timeout 1` on a container still frozen at the end of the
  window returned after 1.13 / 1.15 / 1.19 s (n=80, both runs,
  `observations.stop_container.stop_s`) with the container exited: the
  grace period plus about 0.15 s.
- `suspension_lost` (thawed with no restart) was false in all 160
  repetitions.

## Explicit answers

**Does a Kubernetes deny-all deny when the namespace has a permissive
policy (rung 2)?** No. Kubernetes `NetworkPolicy` objects are unioned and
the allow wins: new connections kept passing for the whole 15 s window in
all repetitions of both runs. A Calico `NetworkPolicy` with `action: Deny`
and `order: 10`, or a `ClusterNetworkPolicy` (v1alpha2) in the Admin tier,
cut new connections in 0.30 s and 0.28 s (medians, n=10 each), the
`kubectl apply` included; the measured `ClusterNetworkPolicy` named pod
peers only, and denying external destinations was not measured. No variant
cut an established TCP connection within 15 s.

**Must the root Kustomization be suspended?** Yes, whenever the app
Kustomization is applied by a parent whose artifact declares
`suspend: false`. Suspending the app alone was undone by the parent at its
next reconcile (median 14.24 s) and the edited policy was restored right
after (median 14.66 s). Suspending the root and then the app kept the edit
for the whole 60 s window.

**Does SIGSTOP stop an agent that is PID 1?** No. `kill` returned 0 in 80 of
80 repetitions and the agent never stopped. Containment was not achieved.

**What does the kubelet do with a frozen container?** It does not detect
the freeze by itself. With an exec probe, runc refuses to exec into a frozen
container and the kubelet reports "Liveness probe errored and resulted in
unknown state"; the container was not killed within the 90 s window (about
18 probe periods). That an errored probe does not count toward the failure
threshold is inferred from that message and the absence of a kill; it
depends on the runtime and kubelet versions (containerd 2.3.4, kubelet
v1.37.0).
With httpGet or tcpSocket the probe fails and the kubelet kills and restarts
the frozen container (median 15.86 s and 45.81 s with cgroup freeze). A
frozen container does not block `StopContainer`, and without a probe the pod
stays Running and Ready.

## Not measured

Argo CD, Cilium, k3d, a real multi-node cloud cluster, conntrack flush, a
`PodDisruptionBudget`, VPA, StatefulSet, DaemonSet and Jobs. Also: kubelet
probes under the Calico Deny or a `ClusterNetworkPolicy`; denying external
destinations (`0.0.0.0/0`, `::/0`); Flux reverting an HPA or Deployment pin;
`spec.paused` against a scale (it was measured only against a template
rollout); `SIGSTOP` on an agent behind an init wrapper or from the node;
deleting a pod while it is frozen.
