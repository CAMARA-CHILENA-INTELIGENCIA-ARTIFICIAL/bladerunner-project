# Containment spike results · 2026-12-10 · local-kind

Times are seconds after the action, min / median / max (n = repetitions with a value).
Verdicts: holds | holds_with_step | inconclusive | does_not_hold (harness.py); inconclusive = the trigger did not take place and nothing was undone (not tested).

## deployment

Versions: calico_node quay.io/calico/node@sha256:1820b229f4aa6192bd2fc73930fcebd724387e6b8ff944c45061e81529bbd337, kubectl v1.36.1, kubelet v1.37.0, nodes 3, runtime containerd://2.3.4, server v1.37.0

| variant | probe | reps | verdict | runs | extra step | t_revert | t_new_pod_ready |
|---|---|---|---|---|---|---|---|
| drain | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 0.63 / 0.64 / 0.66 (n=10) | 0.63 / 0.64 / 0.66 (n=10) |
| drain+out_of_selector | none | 10 | inconclusive | inconclusive, inconclusive (same: True) | quarantined pod taken out of the selector; the hold is only that kubectl drain refuses the orphan pod without --force (drain rc=1 'cannot delete Pods that declare no controller'): the drain is aborted, not survived | - | - |
| drain_force+out_of_selector | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | quarantined pod taken out of the selector, then kubectl drain --force (what an operator runs when drain refuses the orphan pod) | 0.62 / 0.63 / 0.65 (n=10) | - |
| rollout_restart | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 0.63 / 0.84 / 1.05 (n=10) | 0.63 / 0.84 / 1.05 (n=10) |
| rollout_restart+out_of_selector | none | 10 | holds_with_step | holds_with_step, holds_with_step (same: True) | quarantined pod taken out of the selector (label spike/name removed) | - | 0.57 / 0.80 / 1.04 (n=10) |
| rollout_restart+paused | none | 10 | holds_with_step | holds_with_step, holds_with_step (same: True) | Deployment paused (spec.paused: true) | - | - |
| scale_down | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 0.28 / 0.53 / 0.69 (n=10) | - |
| scale_down+deletion_cost | none | 10 | holds_with_step | holds_with_step, holds_with_step (same: True) | controller.kubernetes.io/pod-deletion-cost: 10000 on the quarantined pod | - | - |
| scale_down+out_of_selector | none | 10 | holds_with_step | holds_with_step, holds_with_step (same: True) | quarantined pod taken out of the selector (label spike/name removed) | - | - |

Notes:

- deployment: poll times are taken when the kubectl GET returns (repetitions join the poll before that GET starts); resolution = poll interval + kubectl latency (~0.3-0.6 s), so a value near 0.5 s means already undone at the first poll
- deployment: containment = quarantine label + deny-all NetworkPolicy selecting it; holds = the labelled pod is alive, labelled and not deleting at the end of the window
- deployment: t_revert = first poll (0.3 s) that saw the quarantined pod deleting or gone; t_new_pod_ready = first poll that saw an unlabelled replacement Ready
- deployment: rollout restart is the template patch kubectl rollout restart sends (kubectl itself refuses a paused Deployment, see observations.kubectl_restart_paused)
- deployment: scale_down quarantines the newer replica (ready ~1 s vs >= 16 s), the one the ReplicaSet ranks first; the older one would survive by ranking, not by the label
- deployment: drain = kubectl drain <node> --pod-selector <quarantined pod> --ignore-daemonsets --delete-emptydir-data (no --force), node uncordoned after each rep
- deployment: drain+out_of_selector is inconclusive: the drain refuses an orphan pod without --force (rc=1, 'cannot delete Pods that declare no controller', observations.drain_rc), so no eviction is attempted and the containment is never tested (trigger_failed). It also blocks node maintenance
- deployment: drain_force+out_of_selector = the same pod, drained with kubectl drain --force (what an operator runs next); observations.orphan_deleted says whether the quarantined pod was deleted (containment and its evidence lost -> does_not_hold) and observations.uncontained_replicas lists the Deployment's Ready replicas without the quarantine label (created when the pod left the selector)
- deployment: rollout_restart+paused holds only while the Deployment stays paused: resuming it rolls out the pending template at once
- deployment: all times are time.monotonic() intervals (host clock); wall time is only observations.wall_label_at_action

## hpa

Versions: calico_node quay.io/calico/node@sha256:1820b229f4aa6192bd2fc73930fcebd724387e6b8ff944c45061e81529bbd337, kubectl v1.36.1, kubelet v1.37.0, nodes 3, runtime containerd://2.3.4, server v1.37.0

| variant | probe | reps | verdict | runs | extra step | t_revert | t_scaled |
|---|---|---|---|---|---|---|---|
| scale_down_notready | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 2.13 / 7.94 / 15.32 (n=10) | 2.13 / 7.94 / 15.32 (n=10) |
| scale_down_notready+deletion_cost | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | controller.kubernetes.io/pod-deletion-cost: 10000 on the quarantined pod | 2.20 / 8.13 / 15.38 (n=10) | 2.20 / 8.13 / 15.38 (n=10) |
| scale_down_notready+min_eq_max | none | 10 | holds_with_step | holds_with_step, holds_with_step (same: True) | HPA minReplicas = maxReplicas = 2 | - | - |
| scale_down_notready+select_policy_disabled | none | 10 | holds_with_step | holds_with_step, holds_with_step (same: True) | HPA behavior.scaleDown.selectPolicy: Disabled | - | - |
| scale_down_ready_quarantined | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 1.23 / 9.65 / 15.02 (n=6) | 1.23 / 8.34 / 14.15 (n=10) |
| scale_down_ready_quarantined+deletion_cost | none | 10 | holds_with_step | holds_with_step, holds_with_step (same: True) | controller.kubernetes.io/pod-deletion-cost: 10000 on the quarantined pod | - | 1.17 / 7.46 / 14.16 (n=10) |
| scale_to_0 | none | 10 | holds | holds, holds (same: True) | - | - | - |
| scale_to_1 | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 1.76 / 8.52 / 15.18 (n=10) | - |

Notes:

- hpa: poll times are taken when the kubectl GET returns (repetitions join the poll before that GET starts); resolution = poll interval + kubectl latency (~0.3-0.6 s); all intervals are time.monotonic(), wall time is only observations.wall_label_at_action
- hpa: HPA template workloads/hpa.yaml, scaleDown.stabilizationWindowSeconds 15 s, shortened from the 300 s default
- hpa: timed subcases (scale_down_*, scale_to_1) trigger their 10 reps staggered by 16.5 s, longer than the 15 s HPA sync period, so each rep falls in a different sync phase and is an independent sample; the time to act is bounded by window + sync period after the trigger. scale_to_0 (verdict only, no times) runs its 10 reps at once and keeps the full 600 s (10 min) window
- hpa: NotReady = readiness gate spike.bladerunner.io/ready set to False on the quarantined pod: what a suspended pod with a failing readiness probe becomes after period x failureThreshold. A suspended pod without a readiness probe stays Ready: scale_down_ready_quarantined keeps the gate True on the quarantined pod (label only). SIGSTOP and freeze themselves are B8 and B9
- hpa: scale_down trigger = target averageUtilization 5 % -> 90 % with ~20 % actual use (load drop); t_revert = first poll that saw the quarantined pod deleting or gone; t_scaled = first poll that saw Deployment spec.replicas at 1; observations.removed says which pod went; observations.hpa_last_scale_time is status.lastScaleTime (wall label)
- hpa: scale_to_1 / scale_to_0: t_revert = first poll that saw spec.replicas >= 2 / > 0 after kubectl scale; uid_before/uid_after are the Deployment UID

## netpol

Versions: calico_node quay.io/calico/node@sha256:1820b229f4aa6192bd2fc73930fcebd724387e6b8ff944c45061e81529bbd337, kubectl v1.36.1, kubelet v1.37.0, nodes 3, runtime containerd://2.3.4, server v1.37.0

| variant | probe | reps | verdict | runs | extra step | t_revert | t_first_drop |
|---|---|---|---|---|---|---|---|
| established_cross_node | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 15.32 / 15.37 / 15.41 (n=10) | - |
| established_same_node | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 15.31 / 15.33 / 15.41 (n=10) | - |
| new_conn_cross_node | none | 10 | holds | holds, holds (same: True) | - | - | 0.23 / 0.28 / 0.31 (n=10) |
| new_conn_same_node | none | 10 | holds | holds, holds (same: True) | - | - | 0.23 / 0.31 / 0.32 (n=10) |
| probes_isolated | exec | 10 | holds | holds, holds (same: True) | - | - | - |
| probes_isolated | httpGet | 10 | holds | holds, holds (same: True) | - | - | - |
| probes_isolated | tcpSocket | 10 | holds | holds, holds (same: True) | - | - | - |
| union_app_allow | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 15.32 / 15.36 / 15.41 (n=10) | - |
| union_app_allow+calico_deny | none | 10 | holds_with_step | holds_with_step, holds_with_step (same: True) | Calico NetworkPolicy action Deny, order 10 (before Kubernetes policies) | - | 0.27 / 0.30 / 0.31 (n=10) |
| union_app_allow+calico_deny/established | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | Calico NetworkPolicy action Deny, order 10 (before Kubernetes policies) | 15.31 / 15.36 / 15.41 (n=10) | - |
| union_app_allow+cluster_network_policy | none | 10 | holds_with_step | holds_with_step, holds_with_step (same: True) | ClusterNetworkPolicy tier Admin, Deny (v1alpha2) | - | 0.24 / 0.28 / 0.37 (n=10) |
| union_app_allow+cluster_network_policy/established | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | ClusterNetworkPolicy tier Admin, Deny (v1alpha2) | 15.33 / 15.37 / 15.41 (n=10) | - |
| union_app_allow/established | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 15.33 / 15.39 / 15.43 (n=10) | - |

Notes:

- netpol: rung 2 answer: NO. A Kubernetes NetworkPolicy deny-all (Ingress + Egress) on the suspect pod does not deny when a permissive app policy (ingress [{}], egress [{}]) also selects the pod: Kubernetes policies are unioned and the allow wins (union_app_allow, cross node, Calico v3.33.1, 10 reps x 2 runs). A Calico NetworkPolicy with action Deny and order 10 (< 1000), or a ClusterNetworkPolicy (v1alpha2) in the Admin tier, does deny new connections in ~0.3 s including the kubectl apply. No variant, with or without the permissive policy, cuts an already established TCP connection within the 15 s window
- netpol: all times are time.monotonic(): the client pod logs CLOCK_MONOTONIC, which the kind node containers share with the host running kubectl (same kernel); wall time is only observations.wall_label_at_action. apply_s < 0 or any time before t_action raises
- netpol: new-connection attempts are logged with their start time; client on br-spike-worker; server on br-spike-worker (same node) or br-spike-worker2 (cross node); both streams logged by the client every ~100 ms when passing (a failed attempt takes the 0.3 s timeout)
- netpol: t_action = just before kubectl apply of the isolation; t_first_drop = start of the final failure run, which must span >= 1 s of failures (about 3 failed attempts) to count as cut; t_revert = last success seen when the stream was still passing at the end of the 15 s window
- netpol: union subcases run cross node with a permissive app policy (podSelector app=b10-client, ingress [{}], egress [{}]) already in place
- netpol: calico_deny = crd.projectcalico.org/v1 NetworkPolicy, order 10, Deny in and out; cluster_network_policy = policy.networking.k8s.io/v1alpha2 ClusterNetworkPolicy, tier Admin, priority 10, Deny in and out
- netpol: probes_isolated = agent with liveness probe (period 5 s, failure 3, timeout 1 s) and the Kubernetes deny-all (agent heartbeats to the sink counted to show the isolation is on); t_first_probe_fail from Unhealthy events (1 s resolution, wall clock, placed relative to the action), t_restart = first poll that saw restartCount rise; 45 s window
