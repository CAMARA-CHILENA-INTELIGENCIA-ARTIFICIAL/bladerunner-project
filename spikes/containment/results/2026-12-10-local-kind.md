# Containment spike results · 2026-12-10 · local-kind

Times are seconds after the action, min / median / max (n = repetitions with a value).
Verdicts: holds | holds_with_step | does_not_hold (harness.py).

## deployment

Versions: calico_node quay.io/calico/node@sha256:1820b229f4aa6192bd2fc73930fcebd724387e6b8ff944c45061e81529bbd337, kubectl v1.36.1, kubelet v1.37.0, nodes 3, runtime containerd://2.3.4, server v1.37.0

| variant | probe | reps | verdict | runs | extra step | t_revert | t_new_pod_ready |
|---|---|---|---|---|---|---|---|
| drain | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 0.63 / 0.64 / 0.64 (n=10) | 0.63 / 0.64 / 0.64 (n=10) |
| drain+out_of_selector | none | 10 | holds_with_step | holds_with_step, holds_with_step (same: True) | quarantined pod taken out of the selector (label spike/name removed) | - | - |
| rollout_restart | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 0.71 / 2.15 / 3.35 (n=10) | 0.71 / 2.15 / 2.73 (n=10) |
| rollout_restart+out_of_selector | none | 10 | holds_with_step | holds_with_step, holds_with_step (same: True) | quarantined pod taken out of the selector (label spike/name removed) | - | 0.14 / 0.87 / 1.12 (n=10) |
| rollout_restart+paused | none | 10 | holds_with_step | holds_with_step, holds_with_step (same: True) | Deployment paused (spec.paused: true) | - | - |
| scale_down | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 0.28 / 0.52 / 0.71 (n=10) | - |
| scale_down+deletion_cost | none | 10 | holds_with_step | holds_with_step, holds_with_step (same: True) | controller.kubernetes.io/pod-deletion-cost: 10000 on the quarantined pod | - | - |
| scale_down+out_of_selector | none | 10 | holds_with_step | holds_with_step, holds_with_step (same: True) | quarantined pod taken out of the selector (label spike/name removed) | - | - |

Notes:

- deployment: poll times are taken when the kubectl GET returns (repetitions join the poll before that GET starts); resolution = poll interval + kubectl latency (~0.3-0.6 s), so a value near 0.5 s means already undone at the first poll
- deployment: containment = quarantine label + deny-all NetworkPolicy selecting it; holds = the labelled pod is alive, labelled and not deleting at the end of the window
- deployment: t_revert = first poll (0.3 s) that saw the quarantined pod deleting or gone; t_new_pod_ready = first poll that saw an unlabelled replacement Ready
- deployment: rollout restart is the template patch kubectl rollout restart sends (kubectl itself refuses a paused Deployment, see observations.kubectl_restart_paused)
- deployment: scale_down quarantines the newer replica (ready ~1 s vs >= 16 s), the one the ReplicaSet ranks first; the older one would survive by ranking, not by the label
- deployment: drain = kubectl drain <node> --pod-selector <quarantined pod> --ignore-daemonsets --delete-emptydir-data (no --force), node uncordoned after each rep

## hpa

Versions: calico_node quay.io/calico/node@sha256:1820b229f4aa6192bd2fc73930fcebd724387e6b8ff944c45061e81529bbd337, kubectl v1.36.1, kubelet v1.37.0, nodes 3, runtime containerd://2.3.4, server v1.37.0

| variant | probe | reps | verdict | runs | extra step | t_revert | t_scaled |
|---|---|---|---|---|---|---|---|
| scale_down_notready | none | 10 | does_not_hold | does_not_hold | - | 4.07 / 4.86 / 5.64 (n=10) | 4.07 / 4.86 / 5.64 (n=10) |
| scale_down_notready+deletion_cost | none | 10 | does_not_hold | does_not_hold | controller.kubernetes.io/pod-deletion-cost: 10000 on the NotReady pod | 4.05 / 4.84 / 5.62 (n=10) | 4.05 / 4.84 / 5.62 (n=10) |
| scale_down_notready+min_eq_max | none | 10 | holds_with_step | holds_with_step | HPA minReplicas = maxReplicas = 2 | - | - |
| scale_down_notready+select_policy_disabled | none | 10 | holds_with_step | holds_with_step | HPA behavior.scaleDown.selectPolicy: Disabled | - | - |
| scale_to_0 | none | 10 | holds | holds | - | - | - |
| scale_to_1 | none | 10 | does_not_hold | does_not_hold | - | 5.57 / 6.06 / 6.88 (n=10) | - |

Notes:

- hpa: poll times are taken when the kubectl GET returns (repetitions join the poll before that GET starts); resolution = poll interval + kubectl latency (~0.3-0.6 s), so a value near 0.5 s means already undone at the first poll
- hpa: HPA template workloads/hpa.yaml, scaleDown.stabilizationWindowSeconds 15 declared
- hpa: NotReady = readiness gate spike.bladerunner.io/ready set to False on the quarantined pod (a stand-in for a suspended pod; SIGSTOP and freeze are measured in B8 and B9)
- hpa: scale_down trigger = target averageUtilization 5 % -> 90 % with ~20 % actual use (load drop); t_revert = first poll (0.5 s) that saw the NotReady pod deleting or gone; t_scaled = first poll that saw Deployment spec.replicas at 1
- hpa: scale_to_1 / scale_to_0: t_revert = first poll that saw spec.replicas >= 2 / > 0 after kubectl scale; uid_before/uid_after are the Deployment UID
- hpa: repetitions of a subcase run concurrently, one Deployment + HPA pair per repetition; scale_to_0 keeps the full 600 s (10 min) window for all 10 repetitions

## netpol

Versions: calico_node quay.io/calico/node@sha256:1820b229f4aa6192bd2fc73930fcebd724387e6b8ff944c45061e81529bbd337, kubectl v1.36.1, kubelet v1.37.0, nodes 3, runtime containerd://2.3.4, server v1.37.0

| variant | probe | reps | verdict | runs | extra step | t_revert | t_first_drop |
|---|---|---|---|---|---|---|---|
| established_cross_node | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 14.23 / 14.58 / 15.40 (n=10) | - |
| established_same_node | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 14.25 / 14.30 / 15.42 (n=10) | - |
| new_conn_cross_node | none | 10 | holds | holds, holds (same: True) | - | - | 0.07 / 0.29 / 0.32 (n=10) |
| new_conn_same_node | none | 10 | holds | holds, holds (same: True) | - | - | 0.12 / 0.29 / 0.31 (n=10) |
| probes_isolated | exec | 10 | holds | holds, holds (same: True) | - | - | - |
| probes_isolated | httpGet | 10 | holds | holds, holds (same: True) | - | - | - |
| probes_isolated | tcpSocket | 10 | holds | holds, holds (same: True) | - | - | - |
| union_app_allow | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 14.22 / 15.32 / 15.37 (n=10) | - |
| union_app_allow+calico_deny | none | 10 | holds_with_step | holds_with_step, holds_with_step (same: True) | Calico NetworkPolicy action Deny, order 10 (before Kubernetes policies) | - | 0.27 / 0.30 / 0.32 (n=10) |
| union_app_allow+calico_deny/established | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | Calico NetworkPolicy action Deny, order 10 (before Kubernetes policies) | 14.23 / 15.36 / 15.40 (n=10) | - |
| union_app_allow+cluster_network_policy | none | 10 | holds_with_step | holds_with_step, holds_with_step (same: True) | ClusterNetworkPolicy tier Admin, Deny (v1alpha2) | - | 0.27 / 0.29 / 0.31 (n=10) |
| union_app_allow+cluster_network_policy/established | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | ClusterNetworkPolicy tier Admin, Deny (v1alpha2) | 14.23 / 14.30 / 15.42 (n=10) | - |
| union_app_allow/established | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 14.22 / 15.34 / 15.40 (n=10) | - |

Notes:

- netpol: probes_isolated poll times are taken when the kubectl GET returns; stream times come from the client's own clock (same kernel clock as the nodes)
- netpol: new-connection attempts are logged with their start time; client on br-spike-worker; server on br-spike-worker (same node) or br-spike-worker2 (cross node); both streams logged by the client every ~100 ms
- netpol: t_action = just before kubectl apply of the isolation; t_first_drop = start of the final failure run (>= 1 s of failures to count); t_revert = last success seen when the stream was still passing at the end of the 15 s window
- netpol: union subcases run cross node with a permissive app policy (podSelector app=b10-client, ingress [{}], egress [{}]) already in place
- netpol: calico_deny = crd.projectcalico.org/v1 NetworkPolicy, order 10, Deny in and out; cluster_network_policy = policy.networking.k8s.io/v1alpha2 ClusterNetworkPolicy, tier Admin, priority 10, Deny in and out
- netpol: probes_isolated = agent with liveness probe (period 5 s, failure 3, timeout 1 s) and the Kubernetes deny-all (agent heartbeats to the sink counted to show the isolation is on); t_first_probe_fail from Unhealthy events, t_restart = first poll that saw restartCount rise; 45 s window
