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

## gitops

Versions: calico_node quay.io/calico/node@sha256:1820b229f4aa6192bd2fc73930fcebd724387e6b8ff944c45061e81529bbd337, kubectl v1.36.1, kubelet v1.37.0, nodes 3, runtime containerd://2.3.4, server v1.37.0

| variant | probe | reps | verdict | runs | extra step | t_revert | t_first_drop | t_suspend_reverted | t_traffic_back |
|---|---|---|---|---|---|---|---|---|---|
| delete_app_policy@1m | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 6.39 / 32.94 / 60.14 (n=10) | 0.19 / 0.23 / 0.28 (n=10) | - | 5.94 / 32.88 / 60.04 (n=10) |
| delete_app_policy@30s | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 1.02 / 13.43 / 26.43 (n=10) | 0.18 / 0.23 / 0.27 (n=10) | - | 0.87 / 13.30 / 26.69 (n=10) |
| delete_app_policy@30s+flux_suspend | none | 10 | holds_with_step | holds_with_step, holds_with_step (same: True) | flux suspend kustomization b7-app before the change | - | 0.21 / 0.26 / 0.28 (n=10) | - | - |
| edit_app_policy@1m | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 5.68 / 29.40 / 58.56 (n=10) | 0.19 / 0.25 / 0.41 (n=10) | - | 5.37 / 29.10 / 58.22 (n=10) |
| edit_app_policy@30s | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 0.35 / 14.71 / 27.76 (n=10) | 0.18 / 0.22 / 0.27 (n=10) | - | 0.49 / 14.36 / 27.27 (n=10) |
| edit_app_policy@30s+flux_suspend | none | 10 | holds_with_step | holds_with_step, holds_with_step (same: True) | flux suspend kustomization b7-app before the change | - | 0.20 / 0.25 / 0.30 (n=10) | - | - |
| edit_app_policy@30s+flux_suspend+parent | none | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | flux suspend kustomization b7-app before the change, with b7-app applied by the parent Kustomization b7-root whose artifact declares suspend: false | 0.53 / 14.66 / 28.35 (n=10) | 0.18 / 0.23 / 0.25 (n=10) | 0.53 / 14.24 / 28.35 (n=10) | 0.53 / 14.06 / 28.19 (n=10) |
| edit_app_policy@30s+flux_suspend+root_suspended | none | 10 | holds_with_step | holds_with_step, holds_with_step (same: True) | flux suspend kustomization b7-root (the parent) and then b7-app before the change | - | 0.20 / 0.25 / 0.33 (n=10) | - | - |
| edit_app_policy@30s+reconcile_disabled_annotation | none | 10 | holds_with_step | holds_with_step, holds_with_step (same: True) | kustomize.toolkit.fluxcd.io/reconcile: disabled set on the in-cluster app-allow only (not in the artifact) before the change | - | 0.20 / 0.24 / 0.29 (n=10) | - | - |
| own_policy_not_in_git (own policy is not pruned by Flux; it does not deny: unioned with app-allow) | none | 10 | holds | holds, holds (same: True) | - | - | - | - | - |

Notes:

- gitops: concurrent load: the suspend_sigstop and suspend_freeze measurements ran at the same time as these gitops runs (at least partly); they share no namespace, workload or node: spike-b7, the Flux controllers and the registry ran on br-spike-worker2, spike-b8 and spike-b9 on br-spike-worker; the Flux inventory holds only spike-b7 objects; the freeze targets only the agent container's own cgroup scope
- gitops: suspend the root Kustomization: REQUIRED as an extra step whenever the app Kustomization is itself applied by a parent whose artifact declares suspend: false. flux suspend of b7-app alone was reverted by the parent b7-root at its next reconcile (t_suspend_reverted) and the edited policy was restored right after (edit_app_policy@30s+flux_suspend+parent: does_not_hold); flux suspend of b7-root and then of b7-app kept the edit for the whole window (edit_app_policy@30s+flux_suspend+root_suspended: holds_with_step). Resuming both restores the git state; how fast was not timed (the next repetition only waited, up to 150 s, until app-allow was restored and traffic was back)
- gitops: source = OCIRepository on the in-cluster registry:3 (spike-registry), pinned by digest (spec.ref.digest), populated with flux push artifact --reproducible through a kubectl port-forward (flux CLI v2.10.1 from the pinned archive); the digests are in observations.artifact_digests. Flux source-controller v1.10.2, kustomize-controller v1.10.2
- gitops: containment = edit app-allow (both allow rules removed, the pods fall back to the default-deny of the artifact) or delete it; t_revert = first poll (0.5 s + kubectl latency) that saw app-allow back with the artifact's rules; t_first_drop = first failed new connection after the action and t_traffic_back = first success after it, from the client's CLOCK_MONOTONIC log (new TCP connection every ~100 ms). t_traffic_back can be a few tenths of a second earlier than t_revert because of the poll resolution
- gitops: repetitions are serialized on one Kustomization: each starts only after the previous one was restored and traffic was back. To sample the reconcile phase, the subcases without a hold step (and the parent subcase) wait phase_delays = i/10 of the interval (0, 3, ..., 27 s at 30s) after that restore before acting (observations.phase_delay_s); the time to revert therefore spreads over one interval
- gitops: windows: 2 x interval + 15 s for the subcases where Flux may revert, 2 x interval (two scheduled reconciles) for the hold steps flux_suspend, reconcile_disabled_annotation and root_suspended; a hold step holds only for that window and only while the suspension or annotation stays in place
- gitops: own_policy_not_in_git = a deny-all NetworkPolicy created with kubectl in the managed namespace, then flux reconcile kustomization b7-app (prune: true): the verdict only says whether Flux deleted or changed it (it is not in the Kustomization inventory, observations.own_policy_in_flux_inventory). It does not deny traffic: it is unioned with app-allow (B10)
- gitops: reconcile_disabled_annotation = kustomize.toolkit.fluxcd.io/reconcile: disabled added with kubectl annotate to the in-cluster app-allow only (not in the artifact); kustomize-controller v1.10.2 then left the edited object alone for the window (contained_at_end). Removing the annotation and reconciling restores it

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

## suspend_freeze

Versions: calico_node quay.io/calico/node@sha256:1820b229f4aa6192bd2fc73930fcebd724387e6b8ff944c45061e81529bbd337, kubectl v1.36.1, kubelet v1.37.0, nodes 3, runtime containerd://2.3.4, server v1.37.0

| variant | probe | reps | verdict | runs | extra step | t_first_probe_fail | t_restart | t_beat_back | t_frozen | t_kill_event | t_sigcont | t_sigcont_check |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| cgroup_freeze | exec | 10 | holds | holds, holds (same: True) | - | 0.71 / 2.18 / 3.65 (n=10) | - | - | 0.16 / 0.17 / 0.18 (n=10) | - | - | - |
| cgroup_freeze | httpGet | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 1.75 / 3.20 / 4.67 (n=10) | 14.16 / 15.86 / 17.58 (n=10) | 14.30 / 16.10 / 17.93 (n=10) | 0.15 / 0.18 / 0.21 (n=10) | 11.76 / 13.21 / 14.67 (n=10) | 10.00 / 10.00 / 10.00 (n=10) | 12.07 / 12.08 / 12.12 (n=10) |
| cgroup_freeze | none | 10 | holds | holds, holds (same: True) | - | - | - | - | 0.15 / 0.17 / 0.18 (n=10) | - | - | - |
| cgroup_freeze | tcpSocket | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 31.71 / 33.17 / 34.65 (n=10) | 44.09 / 45.81 / 47.50 (n=10) | 44.22 / 46.05 / 47.88 (n=10) | 0.14 / 0.17 / 0.18 (n=10) | 41.71 / 43.17 / 44.65 (n=10) | - | - |
| ctr_pause | exec | 10 | holds | holds, holds (same: True) | - | 0.68 / 2.05 / 3.43 (n=10) | - | - | 0.17 / 0.19 / 0.20 (n=10) | - | - | - |
| ctr_pause | httpGet | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 1.80 / 3.14 / 4.47 (n=10) | 14.10 / 15.80 / 17.50 (n=10) | 14.34 / 16.05 / 17.80 (n=10) | 0.18 / 0.20 / 0.22 (n=10) | 11.80 / 13.14 / 14.48 (n=10) | 10.00 / 10.00 / 10.00 (n=10) | 12.07 / 12.09 / 12.10 (n=10) |
| ctr_pause | none | 10 | holds | holds, holds (same: True) | - | - | - | - | 0.18 / 0.19 / 0.21 (n=10) | - | - | - |
| ctr_pause | tcpSocket | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 31.82 / 33.21 / 34.61 (n=10) | 44.30 / 45.89 / 47.87 (n=10) | 44.54 / 46.53 / 47.93 (n=10) | 0.17 / 0.19 / 0.20 (n=10) | 41.83 / 43.22 / 44.62 (n=10) | - | - |

Notes:

- suspend_freeze: concurrent load: the gitops case (B7) was running on the cluster during all or part of these runs (compare runs[].started of both cases); they share no namespace, workload or node: spike-b7, the Flux controllers and the registry ran on br-spike-worker2, spike-b8 and spike-b9 on br-spike-worker; the Flux inventory holds only spike-b7 objects; the freeze targets only the agent container's own cgroup scope. The times that depend on the API server or the kubelet (t_first_probe_fail, t_kill_event, t_restart, t_beat_back, StopContainer and the event and log stream latency) were, for the overlapping part, measured under that concurrent load
- suspend_freeze: kubelet with a frozen container: it does not detect the freeze by itself. With an exec liveness probe the probe did not count as failed within the 90 s window (about 18 probe periods of 5 s, 6 x failureThreshold 3): runc refuses to exec into a frozen or paused container and the kubelet reports 'Liveness probe errored and resulted in unknown state' (observations.first_unhealthy_message), which does not count toward failureThreshold, so the kubelet did not kill the container within the window and the freeze held for the whole window. With httpGet the probe times out, and with tcpSocket it fails once the listen backlog is full (the kernel keeps completing handshakes for the frozen process until then); after failureThreshold failures the kubelet kills the frozen container (Killing event) and restarts it: SIGKILL terminates a cgroup v2 frozen task, so the pod is not left stuck. Without a probe the container stays frozen and the pod Running and Ready
- suspend_freeze: StopContainer on a container still frozen at the end of the window (crictl stop --timeout 1, the CRI call the kubelet makes, with the timeout it would take from this pod's terminationGracePeriodSeconds: 1): it returned after 1.13 to 1.19 s (observations.stop_container.stop_s) = the 1 s grace period plus about 0.15 s, with the container EXITED, and the kubelet started a new container; a frozen container does not block StopContainer. A frozen agent cannot handle SIGTERM, so StopContainer takes the whole grace period (30 s by default) before SIGKILL. Deleting the pod while it is frozen was not measured (the case thaws before deleting); that the pod is not left stuck rests on the kubelet liveness kill (httpGet, tcpSocket)
- suspend_freeze: SIGCONT sent 10 s after the freeze (t_sigcont) by a process with the agent's UID 65532 (setpriv on the node, no capability) does not thaw a frozen container: observations.sigcont_same_uid.still_frozen_2s_later, read at t_sigcont_check (2 s after the SIGCONT plus the docker exec), was true with SIGCONT rc 0 in all 160 repetitions of both runs (every probe; in the httpGet subcases the SIGCONT went at 10.0 s and the check at 12.07 to 12.12 s, and in 18 of those 40 the check came after the Killing event reached the host, observations.sigcont_check_after_killing_event, with the container still frozen). Unlike SIGSTOP (B8), the freeze can only be undone through the cgroup or the runtime. The SIGCONT is skipped (sigcont_same_uid null) when the poll had already seen a restart
- suspend_freeze: ctr (containerd v2.3.4) is present in kindest/node v1.37.0 (observations.ctr_version); ctr tasks pause and a write to cgroup.freeze both show 'frozen 1' in cgroup.events; t_frozen = first 0.05 s check that saw it; a freeze not seen within 5 s would be trigger_failed. Only the agent container's cgroup is frozen; docker exec goes only into br-spike-* node containers
- suspend_freeze: t_action = host time.monotonic() just before the docker exec that freezes; heartbeats (kubectl logs -f) and Unhealthy / Killing events (kubectl get events --watch-only --output-watch-events, ADDED and MODIFIED only: the DELETED notices of expired events of earlier pods with the same name are ignored) are stamped with time.monotonic() when the line reaches the host; t_restart = first poll (1 s sleep between polls plus the pods GET) that saw restartCount rise; 90 s window. One pod per repetition, the 10 repetitions of a subcase staggered 2.3 s apart (not a divisor of the 5 s probe period), each with its own kubelet probe worker
- suspend_freeze: suspension_lost = frozen, then not frozen at the end of the window (observations.frozen_at_end false) without a restart: the freeze was undone (does_not_hold); false in all 160 repetitions of both runs
- suspend_freeze: fix round 1: the SIGCONT and its check now run in a thread per repetition, outside the poll; before, they ran inside the poll and their 2 s wait delayed the poll, hence t_restart and t_beat_back, in the httpGet subcases. Those two subcases (cgroup_freeze/httpGet, ctr_pause/httpGet) were re-run, 2 runs x 10 repetitions (runs[].replaced); the none, exec and tcpSocket records are those of the original runs, with suspension_lost added from frozen_at_end

## suspend_sigstop

Versions: calico_node quay.io/calico/node@sha256:1820b229f4aa6192bd2fc73930fcebd724387e6b8ff944c45061e81529bbd337, kubectl v1.36.1, kubelet v1.37.0, nodes 3, runtime containerd://2.3.4, server v1.37.0

| variant | probe | reps | verdict | runs | extra step | t_first_probe_fail | t_restart | t_beat_back | t_kill_event | t_resumed | t_stopped |
|---|---|---|---|---|---|---|---|---|---|---|---|
| A | exec | 10 | inconclusive | inconclusive, inconclusive (same: True) | - | - | - | - | - | - | - |
| A | httpGet | 10 | inconclusive | inconclusive, inconclusive (same: True) | - | - | - | - | - | - | - |
| A | none | 10 | inconclusive | inconclusive, inconclusive (same: True) | - | - | - | - | - | - | - |
| A | tcpSocket | 10 | inconclusive | inconclusive, inconclusive (same: True) | - | - | - | - | - | - | - |
| B | exec | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 1.56 / 2.95 / 4.34 (n=10) | 13.99 / 15.58 / 17.19 (n=10) | 14.02 / 15.84 / 17.68 (n=10) | 11.56 / 12.94 / 14.35 (n=10) | - | 0.00 / 0.00 / 0.00 (n=10) |
| B | httpGet | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 1.56 / 2.94 / 4.32 (n=10) | 14.04 / 15.84 / 17.67 (n=10) | 14.10 / 15.91 / 18.65 (n=10) | 11.56 / 12.95 / 14.33 (n=10) | - | 0.00 / 0.00 / 0.00 (n=10) |
| B | none | 10 | holds | holds, holds (same: True) | - | - | - | 90.35 / 90.95 / 91.37 (n=10) | - | 90.37 / 90.97 / 91.37 (n=10) | 0.00 / 0.00 / 0.00 (n=10) |
| B | tcpSocket | 10 | does_not_hold | does_not_hold, does_not_hold (same: True) | - | 31.53 / 32.90 / 34.28 (n=10) | 43.93 / 45.64 / 47.35 (n=10) | 44.06 / 45.83 / 47.60 (n=10) | 41.53 / 42.91 / 44.30 (n=10) | - | 0.00 / 0.00 / 0.00 (n=10) |

Notes:

- suspend_sigstop: concurrent load: the gitops case (B7) was running on the cluster during all or part of these runs (compare runs[].started of both cases); they share no namespace, workload or node: spike-b7, the Flux controllers and the registry ran on br-spike-worker2, spike-b8 and spike-b9 on br-spike-worker; the Flux inventory holds only spike-b7 objects; the freeze targets only the agent container's own cgroup scope. The times that depend on the API server or the kubelet (t_first_probe_fail, t_kill_event, t_restart, t_beat_back and the event and log stream latency) were, for the overlapping part, measured under that concurrent load
- suspend_sigstop: prediction 'PID 1 does not stop': CONFIRMED. Variant A (targetContainerName, agent = PID 1 of its PID namespace): kill(1, SIGSTOP) from the ephemeral container returned 0 (observations.kill_rc) but /proc/1/stat never showed state T and the agent kept its heartbeat (observations.beats_in_stop_window: 88 to 89 heartbeats reached the host in the 88.5 s from t_action + 1.5 s to t_action + 90 s in all 80 A repetitions of both runs, one a second as when running); the kernel drops SIGSTOP sent to a PID namespace's init from inside that namespace. Every A repetition is therefore inconclusive (trigger_failed: the suspension did not take place), whatever the probe: containment not achieved
- suspend_sigstop: variant B (shareProcessNamespace): the agent is in state T within 0.1 s of the kill (the monitor samples every 0.1 s) and sends no heartbeat while stopped. Without a liveness probe it stays stopped for the whole 90 s window. exec and httpGet liveness probes fail and the kubelet restarts the container (the restart undoes the suspension). A tcpSocket probe keeps passing while the agent is stopped, because the kernel completes the TCP handshake into the listen backlog; it fails only once that backlog (5 in the agent's ThreadingHTTPServer) is full, later than exec and httpGet
- suspend_sigstop: SIGCONT: another process with the agent's UID (65532, no capability; kubectl exec into the agent container, which shares the PID namespace in variant B) resumed the stopped agent (t_resumed, heartbeats back) in every repetition where the agent was still stopped at the end of the window: SIGSTOP is undone by any process with the same UID that sees the PID
- suspend_sigstop: the signal comes from a dedicated ephemeral container 'sig' (the test-agent image, restricted securityContext). PSA restricted in spike-b8 forbids adding CAP_KILL, so the sender relies on running with the agent's UID 65532
- suspend_sigstop: t_action = the monitor's CLOCK_MONOTONIC stamp just before kill() (same kernel as the host running kubectl); t_stopped / t_resumed = the monitor's 0.1 s samples of /proc/<pid>/stat; heartbeats (kubectl logs -f) and Unhealthy / Killing events (kubectl get events --watch-only --output-watch-events, ADDED and MODIFIED only: the DELETED notices of expired events of earlier pods with the same name are ignored) are stamped with time.monotonic() when the line reaches the host, so they lag by the stream latency; t_restart = first poll (1 s sleep between polls plus the kubectl calls of the poll) that saw restartCount rise. One pod per repetition, the 10 repetitions of a subcase staggered 2.3 s apart (not a divisor of the 5 s probe period), each with its own kubelet probe worker
- suspend_sigstop: suspension_lost = the agent left state T before the SIGCONT without a restart and without exiting (the suspension was undone: does_not_hold), read from the monitor's samples (observations.states, state_times_s); false in all 160 repetitions of both runs
- suspend_sigstop: fix round 1: the variant A subcases were re-run (2 runs x 10 repetitions per probe, runs[].replaced) to record observations.beats_in_stop_window (heartbeats that reached the host in [t_action + 1.5 s, end of the stop window], the end being the first of t_action + 90 s, the SIGCONT, t_restart, the Killing event, the target gone and the monitor's end; observations.stop_window_measured_s); the variant B records are those of the original runs, whose states were stored without times: suspension_lost was added as true when heartbeats arrived while stopped (beats_while_stopped > 0) or the agent left T with no SIGCONT; 0 of 80
