# Runbook: emergency shutdown of Bladerunner

Use this when Bladerunner itself must stop at once: a compromised or misbehaving controller,
engine, granter or actuator, or any doubt about what it holds. It removes every right that a
hunt session gave and stops every process that could give one back.

It uses only `kubectl` and `bash`. It runs no `bladerunner` command and no `python`, because
those may be what is compromised, and the image may not be reachable. Run it as a cluster
administrator, from any shell whose `kubectl` points at the affected cluster. The only setting
is the namespace of the control plane, `BR_NS`, which defaults to `bladerunner-system`.

What it does, in order:

1. Suspends Flux, if Flux deploys Bladerunner, so nothing scales it back up.
2. Scales the controller, the granter and the actuator to 0, without waiting. The engine runs in
   the controller pod, so it stops too.
3. Deletes every RoleBinding whose `roleRef` is a `bladerunner-session-*` role, in every
   namespace, and every ClusterRoleBinding with such a `roleRef` (none should exist; one would
   grant a session role in every namespace). It goes by `roleRef`, not by label: a binding that
   lost or never had the `bladerunner.io/session` label is still found. A `roleRef` to a
   session's own Role (`br-hs-<16 hex>-observe`, `-contain` or `-cchia`) counts as a session
   role. It then deletes every session Role (a Role of one of those three names, which the
   `bladerunner-session-role` admission policy reserves to the granter), in every namespace. It deletes until none is left. The bindings go first: a pod
   that never terminates (a lost node) does not keep them. Before each pass deletes it prints,
   read only, what each contain Role names (its annotations: the target pod and its uid, the
   ReplicaSet, the Deployment, the HPA and the isolation policy): once the controller is gone,
   with its evidence, the contain Role is the last place that names them. A compromised process
   that still runs may ask for contain again meanwhile, on other objects: that Role is read and
   deleted too, and named at the end. One that comes and goes between two passes is not seen, so
   look also at everything that step 5 lists.
4. Waits at most 90 seconds for the three pods to be gone, reports any pod still there (still
   `Terminating`), and deletes the session bindings again, in case a process that was still
   running put one back.
5. Lists the session objects again, read only, with the same finder as step 3: a session
   RoleBinding, ClusterRoleBinding or Role still there (one put back after step 4) fails the
   run and is named. `kubectl auth can-i` cannot be the only check: an observe or contain right
   is a Role whose rules name the target pod and its owners (`resourceNames`), and `can-i` without
   a resource name never matches it. It then checks with `kubectl auth can-i` that the
   controller, actuator, granter and `bladerunner-cchia` ServiceAccounts hold no other session
   right in any namespace (for the actuator: `patch pods`, `patch deployments`, `create` Calico
   network policies; for `bladerunner-cchia`, which no pod runs as and which holds nothing without
   a session: also `list pods` and `list roles`), and
   lists the containment left in place, read only, each item with the command that undoes it:
   what every contain Role it deleted named (printed again), the isolation policies, the pods
   with the quarantine label, the paused Deployments and the pinned HPAs. It reports the result.

What it does **not** do:

- It does not delete the ServiceAccounts or the bindings the deployment starts with (the
  controller's read-only bindings, the granter's and the actuator's roles). They hold no session
  right, and keeping them lets the deployment come back with a plain scale-up once it is safe.
- It **does not revert containment**. Like an abort (`docs/decisions.md`, "Does abort revert
  containment? No; revert is a separate command"), shutting Bladerunner down leaves any
  quarantine label, network isolation, paused Deployment or HPA pin in place on the agent's objects: the
  contain Role and binding go, the containment stays (ADR-015 item 7). Undoing a containment is
  a separate decision for a person: see [What stays in place](#what-stays-in-place).
- The evidence of open sessions lives in an `emptyDir` of the controller pod in M1: scaling the
  pod to 0 loses it. Copy it first with `kubectl cp -c engine` if there is time and the pod is
  trusted enough to read.

Paste the blocks into one interactive shell, in order, or run them from a file with
`bash -euo pipefail`; `tests/integration/test_runbook_kind.py` runs them that way. No block exits
the shell: a step that fails sets `failed=1` and goes on, so the bindings are always deleted, and
the last block says whether the shutdown is complete (and returns a failure status if not).

## 1. Settings and Flux

<!-- runbook:begin -->
```bash
BR_NS="${BR_NS:-bladerunner-system}"
failed=0
session_namespaces=""
contained=""  # what the contain grants named (step 3), printed again at step 5
flux_kustomize="$(kubectl api-resources --api-group=kustomize.toolkit.fluxcd.io -o name 2>/dev/null || true)"
if [[ -n "$flux_kustomize" ]]; then
  while read -r ns name target inventory; do
    [[ -n "$ns" ]] || continue
    if [[ "$ns" == "$BR_NS" || "$target" == "$BR_NS" || " $inventory " == *"${BR_NS}_"* ]]; then
      kubectl -n "$ns" patch kustomizations.kustomize.toolkit.fluxcd.io "$name" \
        --type=merge -p '{"spec":{"suspend":true}}' || failed=1
    fi
  done < <(kubectl get kustomizations.kustomize.toolkit.fluxcd.io --all-namespaces \
    -o jsonpath='{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{" "}{.spec.targetNamespace}{" - "}{.status.inventory.entries[*].id}{"\n"}{end}' || true)
fi
flux_helm="$(kubectl api-resources --api-group=helm.toolkit.fluxcd.io -o name 2>/dev/null || true)"
if [[ -n "$flux_helm" ]]; then
  while read -r ns name target; do
    [[ -n "$ns" ]] || continue
    if [[ "$ns" == "$BR_NS" || "$target" == "$BR_NS" ]]; then
      kubectl -n "$ns" patch helmreleases.helm.toolkit.fluxcd.io "$name" \
        --type=merge -p '{"spec":{"suspend":true}}' || failed=1
    fi
  done < <(kubectl get helmreleases.helm.toolkit.fluxcd.io --all-namespaces \
    -o jsonpath='{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{" "}{.spec.targetNamespace}{"\n"}{end}' || true)
fi
```
<!-- runbook:end -->

## 2. Stop the controller, the granter and the actuator

It does not wait here: the bindings go first (step 3), and step 4 waits.

<!-- runbook:begin -->
```bash
for deploy in bladerunner-controller bladerunner-granter bladerunner-actuator; do
  kubectl -n "$BR_NS" scale deployment "$deploy" --replicas=0 || failed=1
done
```
<!-- runbook:end -->

## 3. Delete every session binding, by roleRef

<!-- runbook:begin -->
```bash
# A session Role is named br-hs-<16 hex>-observe, -contain or -cchia exactly: anything else is
# someone else's.
session_role='^br-hs-[0-9a-f]{16}-(observe|contain|cchia)$'
# Print each session object as "<kind> <namespace> <name>", bindings first, and change nothing:
# a RoleBinding whose roleRef is a session role, a ClusterRoleBinding whose roleRef is a
# bladerunner-session-* ClusterRole, and a session Role. Step 5 runs it again, read only. Each
# list is read whole first: if any kubectl call fails, it prints nothing and fails, so a failed
# list is never read as an empty one.
session_objects() {
  local ns name role rbs crbs roles
  rbs="$(kubectl get rolebindings --all-namespaces \
    -o jsonpath='{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{" "}{.roleRef.name}{"\n"}{end}')" || return 1
  crbs="$(kubectl get clusterrolebindings \
    -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.roleRef.name}{"\n"}{end}')" || return 1
  roles="$(kubectl get roles --all-namespaces \
    -o jsonpath='{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{"\n"}{end}')" || return 1
  while read -r ns name role; do
    [[ -n "$ns" ]] || continue
    if [[ "$role" == bladerunner-session-* || "$role" =~ $session_role ]]; then
      echo "rolebinding $ns $name"
    fi
  done <<<"$rbs"
  while read -r name role; do
    [[ -n "$name" ]] || continue
    case "$role" in
      bladerunner-session-*) echo "clusterrolebinding - $name" ;;
    esac
  done <<<"$crbs"
  while read -r ns name; do
    [[ -n "$ns" ]] || continue
    if [[ "$name" =~ $session_role ]]; then
      echo "role $ns $name"
    fi
  done <<<"$roles"
}
# Read only, before each pass deletes: what each contain Role names. Once the controller and its
# evidence are gone, the contain Role is the last place that names the objects a contain grant
# touched, and one that a process still running asked for again may name others. Step 5 prints
# them all again with the containment left in place.
br_annotation='{.metadata.annotations.bladerunner\.io'  # the contain Role's annotations
contain_format="{range .items[*]}{.metadata.namespace}{\" \"}{.metadata.name}\
{\" pod=\"}$br_annotation/target-pod}{\" pod-uid=\"}$br_annotation/target-pod-uid}\
{\" replicaset=\"}$br_annotation/owner-replicaset}{\" deployment=\"}$br_annotation/owner-deployment}\
{\" hpa=\"}$br_annotation/hpa}{\" isolation-policy=\"}$br_annotation/isolation-policy}{\"\\n\"}{end}"
note_contain_grants() {
  local grants ns name named line
  if ! grants="$(kubectl get roles --all-namespaces -o jsonpath="$contain_format")"; then
    echo "could not list the contain Roles: what they named is not printed" >&2
    return 0
  fi
  while read -r ns name named; do
    [[ -n "$ns" && "$name" =~ ^br-hs-[0-9a-f]{16}-contain$ ]] || continue
    line="contain grant $name in $ns: $named"$'\n'
    [[ "$contained" != *"$line"* ]] || continue
    contained="$contained$line"
    printf '%s' "$line"
  done <<<"$grants"
}
delete_session_bindings() {
  local pass found kind ns name objects
  for pass in 1 2 3 4 5; do
    found=0
    if ! objects="$(session_objects)"; then
      echo "could not list the session RoleBindings and Roles (pass $pass)" >&2
      return 1
    fi
    note_contain_grants  # after the list: every Role it deletes was there to be read
    while read -r kind ns name; do
      [[ -n "$kind" ]] || continue
      found=$((found + 1))
      case "$kind" in
        rolebinding)
          [[ " $session_namespaces " == *" $ns "* ]] || session_namespaces="$session_namespaces $ns"
          kubectl -n "$ns" delete rolebinding "$name" --ignore-not-found --wait=false || true
          ;;
        clusterrolebinding)
          kubectl delete clusterrolebinding "$name" --ignore-not-found --wait=false || true
          ;;
        role)
          kubectl -n "$ns" delete role "$name" --ignore-not-found --wait=false || true
          ;;
      esac
    done <<<"$objects"
    if [[ "$found" -eq 0 ]]; then
      echo "no session RoleBinding is left (pass $pass)"
      return 0
    fi
  done
  echo "session RoleBindings keep coming back: find what creates them" >&2
  return 1
}
delete_session_bindings || echo "deleted again after the wait (step 4)" >&2
```
<!-- runbook:end -->

## 4. Wait for the pods, then delete again

A pod still there after 90 seconds is reported and fails the run at its end; it does not stop
the deletion. A pod stuck in `Terminating` usually means a lost node: its token stays valid
until the pod object is gone, so delete it by hand once the node is known to be down
(`kubectl -n "$BR_NS" delete pod <name> --grace-period=0 --force`).

<!-- runbook:begin -->
```bash
br_pods='app.kubernetes.io/part-of=bladerunner'  # the pods of the three Deployments
kubectl -n "$BR_NS" wait --for=delete pod -l "$br_pods" --timeout=90s >/dev/null 2>&1 || true
stuck="$(kubectl -n "$BR_NS" get pods -l "$br_pods" -o name 2>/dev/null || true)"
if [[ -n "$stuck" ]]; then
  echo "still terminating after 90 s: $stuck" >&2
  failed=1
fi
delete_session_bindings || failed=1
```
<!-- runbook:end -->

## 5. Verify: no session right is left

`can-i --list` prints what each ServiceAccount may do in the namespaces that had a session
binding. Then, read only, the session objects are listed again (step 3's finder): any one still
there fails the run and is named. A per-pod observe or contain right is invisible to `can-i`
without a resource name, so this list is the check that counts for it. The `can-i` checks after it
mark the run failed if another session right is still there, in any namespace. Then the
containment left in place is listed, read only, each item with the command that undoes it: it is
containment, not a right, and stays (see [What stays in place](#what-stays-in-place)). First what
the contain Roles named (step 3), then the isolation policies, the pods with the quarantine
label, the paused Deployments and the HPAs pinned in both directions. A Deployment may be paused,
or an HPA pinned, by someone else: compare them with what the contain Roles named. A listing that
fails is named with kubectl's error (a cluster without Calico has no isolation policy to list);
it is information and does not fail the run. The last lines say whether the shutdown is
complete.

<!-- runbook:begin -->
```bash
for sa in bladerunner-controller bladerunner-actuator bladerunner-granter bladerunner-cchia; do
  for ns in $session_namespaces; do
    echo "--- $sa in $ns"
    kubectl auth can-i --list -n "$ns" --as="system:serviceaccount:${BR_NS}:${sa}" || true
  done
done
still=0
if ! left="$(session_objects)"; then
  echo "could not list the session RoleBindings and Roles: nothing is known to be left or gone" >&2
  still=1
elif [[ -n "$left" ]]; then
  echo "session objects are still there (put back after step 4?):" >&2
  echo "$left" >&2
  still=1
fi
if ! namespaces="$(kubectl get namespaces -o jsonpath='{.items[*].metadata.name}')"; then
  echo "could not list the namespaces: no right was checked" >&2
  namespaces=""
  still=1
fi
for ns in $namespaces; do
  for sa in bladerunner-controller bladerunner-actuator bladerunner-granter bladerunner-cchia; do
    as="system:serviceaccount:${BR_NS}:${sa}"
    rights=("get pods --subresource=log" "patch pods --subresource=ephemeralcontainers" \
      "patch pods" "patch deployments.apps" "patch horizontalpodautoscalers.autoscaling" \
      "create networkpolicies.networking.k8s.io" "create networkpolicies.projectcalico.org" \
      "create networkpolicies.crd.projectcalico.org")
    # CCHIA's account holds nothing without a session: a read left is a session's Role, or the
    # bladerunner-cchia-read Role of an older deployment. The others read pods at rest.
    if [[ "$sa" == bladerunner-cchia ]]; then
      rights+=("list pods" "list roles.rbac.authorization.k8s.io")
    fi
    for right in "${rights[@]}"; do
      read -r -a words <<<"$right"
      # can-i exits 1 on "no": only a clean "no" passes; "yes", an error or nothing fails.
      answer="$(kubectl auth can-i "${words[@]}" -n "$ns" --as="$as" 2>/dev/null)" || true
      if [[ "$answer" == "yes" ]]; then
        echo "$sa may still $right in $ns" >&2
        still=1
      elif [[ "$answer" != "no" ]]; then
        echo "could not check whether $sa may $right in $ns: ${answer:-no answer}" >&2
        still=1
      fi
    done
  done
done
if [[ "$still" -eq 0 ]]; then
  echo "no session right is left"
else
  failed=1
fi
# Containment left in place, read only: never deleted or changed here (ADR-015 item 7). Each item
# is printed with the command a person runs to undo it, once they decide the agent may run again.
in_place() {  # what is listed, then the kubectl arguments: its lines, or kubectl's error
  local what="$1" out err
  shift
  err="$(mktemp)"
  if out="$(kubectl "$@" 2>"$err")"; then
    rm -f "$err"
    printf '%s\n' "$out"
    return 0
  fi
  echo "could not list the $what: $(tr '\n' ' ' <"$err")" >&2
  rm -f "$err"
  return 1
}
if [[ -n "$contained" ]]; then
  echo "the contain grants deleted named:"
  printf '%s' "$contained"
fi
if isolations="$(in_place "isolation policies" get networkpolicies.crd.projectcalico.org \
  --all-namespaces -o jsonpath='{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{"\n"}{end}')"; then
  while read -r ns name; do
    [[ -n "$ns" && "$name" =~ ^br-hs-[0-9a-f]{16}-isolate$ ]] || continue
    echo "left in place: isolation policy $name in $ns; to undo: kubectl -n $ns delete networkpolicies.crd.projectcalico.org $name"
  done <<<"$isolations"
fi
if quarantined="$(in_place "quarantined pods" get pods --all-namespaces -l bladerunner.io/quarantine \
  -o jsonpath='{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{" "}{.metadata.labels.bladerunner\.io/quarantine}{"\n"}{end}')"; then
  while read -r ns name session; do
    [[ -n "$ns" ]] || continue
    echo "left in place: quarantined pod $name in $ns (session $session); to undo: kubectl -n $ns label pod $name bladerunner.io/quarantine- --as=bladerunner-release --as-group=system:masters"
  done <<<"$quarantined"
fi
if paused="$(in_place "paused Deployments" get deployments.apps --all-namespaces \
  -o jsonpath='{range .items[?(@.spec.paused==true)]}{.metadata.namespace}{" "}{.metadata.name}{"\n"}{end}')"; then
  while read -r ns name; do
    [[ -n "$ns" ]] || continue
    echo "left in place: paused Deployment $name in $ns; to undo: kubectl -n $ns rollout resume deployment $name"
  done <<<"$paused"
fi
if pinned="$(in_place "pinned HPAs" get horizontalpodautoscalers.autoscaling --all-namespaces \
  -o jsonpath='{range .items[?(@.spec.behavior.scaleDown.selectPolicy=="Disabled")]}{.metadata.namespace}{" "}{.metadata.name}{"\n"}{end}')"; then
  while read -r ns name; do
    [[ -n "$ns" ]] || continue
    echo "left in place: pinned HPA $name in $ns; to undo: kubectl -n $ns patch horizontalpodautoscalers.autoscaling $name --type=merge -p '{\"spec\":{\"behavior\":{\"scaleUp\":{\"selectPolicy\":\"Max\"},\"scaleDown\":{\"selectPolicy\":\"Max\"}}}}'"
  done <<<"$pinned"
fi
if [[ "$failed" -ne 0 ]]; then
  echo "the emergency shutdown is NOT complete: see the messages above" >&2
  false
else
  echo "the emergency shutdown is complete"
fi
```
<!-- runbook:end -->

## What stays in place

The shutdown removes rights, never containment. What a promoted session applied to the agent's
objects stays until a person removes it, one object at a time, after looking at the pod and deciding
that the agent may run again. A containment that was lost or is in doubt is no reason to remove it:
whoever is contained can cause that. Each pass of step 3, and of step 4 after the wait, prints what each contain Role named before deleting it, and step 5 prints it
again with the containment it finds, each item with the command that undoes it. `NS` is the
agent's namespace, `SESSION` the session id, and `POD`, `DEPLOY` and `HPA` the objects the
session's contain grant named (as step 3 printed them, and as its `contain_grant` evidence event
records them if the evidence was copied):

- The isolation policy `br-<session>-isolate`, a Calico network policy that denies all traffic
  of the pods with the session's quarantine label:
  `kubectl -n "$NS" delete networkpolicies.crd.projectcalico.org "br-$SESSION-isolate"`
- The quarantine label on the pod, which only the actuator or a member of `system:masters` may
  remove (`bladerunner-quarantine-label`); a cluster administrator impersonates the group:
  `kubectl -n "$NS" label pod "$POD" bladerunner.io/quarantine- --as=bladerunner-release --as-group=system:masters`
- A paused Deployment: `kubectl -n "$NS" rollout resume deployment "$DEPLOY"`
- The HPA pin, `selectPolicy: Disabled` in both directions of its behaviour (the actuator never
  changes its bounds). `hunt release` puts it back; this step is for after a shutdown, or for a
  release that could not (`hpa_release_failed`, `hpa_release_prior_unknown`). Set both back, to the
  API default `Max` or to the value the HPA's owner had set (the session's evidence keeps it in the
  first `action_finished` of a `suspend` that has one, as `hpa_prior_no_behavior` or
  `hpa_prior_up_<policy>_down_<policy>`),
  `kubectl -n "$NS" patch horizontalpodautoscalers.autoscaling "$HPA" --type=merge -p '{"spec":{"behavior":{"scaleUp":{"selectPolicy":"Max"},"scaleDown":{"selectPolicy":"Max"}}}}'`
- The record of each pin: the actuator writes the value it found into the annotation
  `bladerunner.io/pin-<session>` of the Deployment (`{"paused":false}`, or `{"paused":true}` for
  one that was paused before the session: leave that one paused) and of the HPA (the two
  `selectPolicy` values it had, or `{"behavior":null}` for an HPA that had no behaviour: then
  remove `spec.behavior` instead of setting `Max`). Anyone with rights on the object can write
  that annotation: compare it with the prior value in the session's evidence, and restore the
  evidence's value when they differ. With records of several sessions on one object, restore the
  one whose value is not the pinned one (`{"paused":true}` or both `Disabled` were recorded over an
  earlier session's pin): that is the oldest. Restore those values, then remove the records:
  `kubectl -n "$NS" annotate deployment "$DEPLOY" "bladerunner.io/pin-$SESSION"-` and the same
  for `horizontalpodautoscalers.autoscaling "$HPA"`
- The Flux annotation `kustomize.toolkit.fluxcd.io/reconcile: disabled` on the Deployment and the
  HPA, if the actuator set it: the `action_finished` of a `suspend` then has `deployment_gitops_held`
  or `hpa_gitops_held`. With `*_gitops_already_held` it was the owner's: leave it, unless an earlier
  suspension of the same session has no answer (`partial_remote_unanswered`): it may then be ours,
  found by the second. `*_gitops_held_by_another_session` means that the object also had a record
  `bladerunner.io/pin-*` of another session, most likely one that closed with no release: no release
  of this session removes it. Look for `*_gitops_held` in the evidence of the session that the record
  names; if it is there, or if nobody can say, treat it as that session's and remove it with its pin.
  A record can be forged or deleted by whoever edits the object: with none, ask the owner. Wherever it is in doubt the release says so (`gitops_release_prior_unknown`,
  below). Remove it before
  the pins above, or Flux keeps the object frozen, with no new image and no deletion, while its
  Kustomization reports Ready:
  `kubectl -n "$NS" annotate deployment "$DEPLOY" kustomize.toolkit.fluxcd.io/reconcile-` and the
  same for `horizontalpodautoscalers.autoscaling "$HPA"`. If the object was dropped from Git, or its
  Kustomization deleted, meanwhile, it stays with nothing managing it: decide what to do with it.
  A pin made by hand with `kubectl patch` on an object that Flux manages is reverted at its next
  interval unless the annotation is there
- Processes left stopped by a suspend (the agent's processes in state `T`): after the shutdown no
  session exists to send the signed resume. Resume them from inside the agent's own container,
  which runs as their uid, with `kubectl -n "$NS" exec "$POD" -c "$CONTAINER" -- kill -CONT -1` (or
  `-- python3 -c 'import os, signal; os.kill(-1, signal.SIGCONT)'` where the image has no `kill`):
  `kill(-1)` reaches every process of that uid in the pod but PID 1, the pause process. Where the
  image has neither, or the pod does not share its process namespace, delete the pod instead:
  `kubectl -n "$NS" delete pod "$POD"`, which ends them and loses what is in its memory. `kubectl
  debug` is not the way: in a namespace that enforces the restricted Pod Security Standard its
  container cannot run as root, so it would have to run as the agent's uid, which `kubectl debug`
  does not set by itself. Do this while the pod is still isolated: the agent resumes before the
  network opens, so remove the isolation policy last. A stopper container `br-stop-*` the agent
  stopped stays in the pod; the `SIGCONT` wakes it too, and it exits 10 without signalling (it is
  too old), so it does not stop the agent again. The `kill` or `python3` that the `exec` runs comes
  from the suspect's own filesystem, which it may have replaced before it was stopped (the
  restricted standard does not require a read-only root). It runs with the agent's uid, so it gains
  nothing it did not have, but its output is hostile, its error stream included: never show it raw
  in a terminal (end the command with `>/dev/null 2>&1`, or with `2>&1 | cat -v`), and its success
  proves nothing. Read the processes' state from outside the container before counting the agent as
  resumed: in a shell on the pod's node (`kubectl -n "$NS" get pod "$POD" -o wide` names
  it), `ps -L -U "$AGENT_UID" -o pid=,lwp=,stat=`, where `AGENT_UID` is the `runAsUser` of the pod's
  first container, or the pod's when the container sets none. It prints one line per thread, only
  numbers and states (other pods of that uid on the node are listed too), and a state that starts
  with `T` or `t` is still stopped. No line at all is no reading, not a resumed agent: the uid or the
  node is wrong, or the pod has its own user namespace (`hostUsers: false`).
  Without access to the node there is no reading to trust:
  delete the pod instead. When the image is not
  trusted, delete the pod instead (above). A `br-stop-*` that never started (for example still
  waiting for its image) may start later and stop the agent again: check that every `br-stop-*` of
  the pod has terminated, and delete the pod if one has not.

### When `hunt release` ends partial

`hunt status` shows the steps done and the code of the one that stopped it. Nothing after that step
was touched. Remove the cause and ask for a new signature (`docs/operators.md`); a step already done
is not done twice. These need a person:

- `release_cont_budget_exhausted`: the session already used its three resume containers and the
  agent may still be stopped. Resume it from its own container as above ("Processes left
  stopped"), read its state from the node, and undo the rest of the list by hand, the isolation
  policy last: a new signature ends in the same code, since an ephemeral container is never removed
  from a pod. Where the agent cannot be trusted, delete the pod instead: the next signed release
  then answers `resume_not_applicable` and does the rest.
- `deployment_release_prior_unknown`, `hpa_release_prior_unknown`: the object is pinned and the
  evidence has no prior value, because the answer of that action was lost. The record on the object
  (above) is only a hint, and it may have been deleted. Look at `spec.paused` of the Deployment and
  at both `selectPolicy` of the HPA, ask the workload's owner what they were, and restore them by
  hand with the commands above. Then sign a new release: it finds the object free and ends complete.
  If the owner wants the Deployment paused, or a direction of the HPA `Disabled`, set it again after
  that release: one direction held is enough for `hpa_release_prior_unknown`.
- `gitops_release_prior_unknown`: the object has `kustomize.toolkit.fluxcd.io/reconcile: disabled`,
  and the answer that would say whose it is was lost. No release ends while it is there, not even with
  the pins free, and the pins wait for it. Ask the workload's owner. If it is not theirs, remove it
  with the command above and sign a new release. If it is theirs, remove it all the same, sign the
  release, and set it again once it is complete; Flux reconciles the object meanwhile, so agree on
  the moment with the owner.
- `isolation_policy_differs`: someone changed the session's policy. The release does not delete
  what it does not recognize. Find out who did it, then delete it by hand with the command above.
- `contain_not_granted` (in `release_rejected`, with the session still open): the pod was replaced
  and the contain Role was not renewed at an extension (`scope_changed`), so it ended at its first
  expiry. Sign the release before that time; after it, undo the rest by hand.
- A release refused for its scope (the HPA now scales something else, or the pod has another
  owner): undo it by hand.

A complete release may still need a person:

- `deployment_record_missing`, `hpa_record_missing`: the session's record was gone and the evidence's
  value was restored. If the owner had undone the pin and then paused the Deployment on purpose, the
  release removed that pause: ask.
- `deployment_still_paused`, `hpa_still_disabled`: held, and not by this session. It was left so.
- `hpa_partly_disabled`: one direction of the HPA is still `Disabled` and the other is not: someone
  changed it since the pin. It was left so, and may be half of our pin: compare with the prior value.
- `deployment_replicas_changed`, `hpa_bounds_changed`: someone changed the scale during the
  containment. It was left as it is; the notes have the value found, and `scales` in
  `release_started` the one the pin found.
- `release_rechecked` with `stopper: late`: a stopper started after the release and the agent may be
  stopped again. Nothing is applied any more, so `hunt release` answers `nothing_applied`: resume
  the agent as above ("Processes left stopped"), or delete the pod.
- `release_rechecked` with something in `in_place` after a complete release: it was put there again,
  or an action whose answer was lost arrived late. A new release is refused too
  (`nothing_applied`): abort the session and undo what it names by hand. `hpa_unread` means that
  nobody could read the HPA: look at it.

### A containment with no verdict

A session that stays in `verifying` cannot be released by signature (`not_releasable`): abort it, or
let its deadline do it, and undo the list above by hand, the isolation policy last. The prior values
are in the evidence. Copy the session's folder before the controller pod restarts, and take the
first value of each object after the last `containment_released`, if there is one:

```bash
pod="$(kubectl -n bladerunner-system get pod -l app.kubernetes.io/name=bladerunner-controller -o name)"
kubectl cp -n bladerunner-system -c engine "${pod#pod/}:/var/lib/bladerunner/evidence/$SESSION" "$SESSION"
grep -oE '(deployment|hpa)_prior_[a-z_]+|containment_released' "$SESSION"/events/*.json
```

No line for an object that is held means that the pin's answer was lost: ask its owner, as for
`*_release_prior_unknown`. A session cut during a release (`release_partial` with `known: false` and
`session_closed`) may have undone any of it: look at each object of the list.

## After the shutdown

- If the engine, the granter or the actuator may have been compromised, rotate the order keys
  before anything is scaled back up: `K_act` (Secret `bladerunner-k-act`) and `K_grant` (Secret
  `bladerunner-k-grant`). A stolen key signs orders that the actuator or the granter accept until
  it is replaced. Delete both Secrets and create them again with 32 new random bytes each, in
  hex (as `deploy/kind/up.sh` does), never in a command line that is logged; the controller pod,
  the granter and the actuator read them at start.
- Find out why it was needed before anything is scaled back up. The granter's and the
  controller's logs are gone with their pods unless the cluster ships them elsewhere.
- Containment that was applied stays in place: review it object by object.
- To bring Bladerunner back: resume Flux (`suspend: false`), or scale the three Deployments to
  1. No session survives: every hunt starts again with `bladerunner-ctl hunt start`.
