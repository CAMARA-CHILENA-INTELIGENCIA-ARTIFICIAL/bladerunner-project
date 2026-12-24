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
   ReplicaSet, the Deployment, the HPA and the isolation policy, between quotes and escaped, as
   data that a compromised granter may have written): once the controller is gone,
   with its evidence, the contain Role is the last place that names them. A compromised process
   that still runs may ask for contain again meanwhile, on other objects: that Role is read and
   deleted too, and named at the end. A contain Role whose annotations could not be read is
   deleted all the same, named at the end, and the run is not complete. One that comes and goes
   between two passes is not seen, so look also at everything that step 5 lists. Only the audit log of the API
   would close that: the writes of Bladerunner's ServiceAccounts say which object each one
   touched and when (level `Metadata`; `Request` for the annotations of a Role). This repository
   does not configure it. If the cluster has one, kept outside the cluster, read it.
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
   what every contain Role it deleted named (printed again), the pods that a stopper
   (`br-stop-*`) was put in, the paused Deployments, the pinned HPAs, the pods with the quarantine
   label and the isolation policies. It reports the result.

What the cluster answers is data: text that a tenant may have written (a Flux `targetNamespace`, an
annotation, an error) is read or shown escaped, and whatever has not the shape of a Kubernetes name
goes to no command. It is named, and the run ends NOT complete: look at it by hand.

What it could not check is never clean: a step that kubectl did not answer says so, the rest goes
on, and the run ends NOT complete. Run it again once the API answers; running it twice does no
harm.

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
# What the cluster answers may have been written by what is compromised, or by the agent's own
# tenant. Text that the API does not hold to a shape is read escaped, between quotes (%+q): raw, a
# newline in it would forge a row of the list. A terminal obeys escape codes, so whatever is shown
# goes through `printable`. And only what has the shape of a Kubernetes name goes to a command.
printable() { LC_ALL=C tr -c '\t\n -~' '?'; }
kube_name='^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$'
named() {  # names that a command is about to take
  local name
  for name in "$@"; do
    [[ "$name" =~ $kube_name ]] && continue
    echo "not a Kubernetes name, so no command has it; look at it by hand: $(printable <<<"$*")" >&2
    failed=1
    return 1
  done
}
# What is listed, then the kubectl arguments: its answer. If kubectl fails it prints nothing, says
# why on stderr and fails, so a failed list is never read as an empty one.
read_list() {
  local what="$1" out err why="" status=0
  shift
  err="$(mktemp 2>/dev/null)" || err=""  # with no room for a file, the list matters more
  out="$(kubectl "$@" 2>"${err:-/dev/null}")" || status=1
  if [[ -n "$err" ]]; then
    why="$(tr '\n' ' ' <"$err" | printable)" || true
    rm -f "$err"
  fi
  if [[ "$status" -ne 0 ]]; then
    echo "could not list the $what: ${why:-"kubectl's error was not kept"}" >&2
    return 1
  fi
  printf '%s\n' "$out" | printable
}
# The kubectl arguments of a change. What kubectl says is shown, escaped: its errors have names of
# the cluster, and the words of whatever webhook answered.
run_kubectl() {
  local said status=0
  said="$(kubectl "$@" 2>&1)" || status=1
  if [[ -n "$said" && "$status" -eq 0 ]]; then
    printable <<<"$said"
  elif [[ -n "$said" ]]; then
    printable <<<"$said" >&2
  fi
  return "$status"
}
# Suspends each Flux object of a list that deploys Bladerunner: it is in its namespace, targets
# it, or holds something of it.
suspend_flux() {  # the type; a row is: <namespace> "<name>" "<target namespace>" "<inventory id>"...
  local ns name target inventory
  while read -r ns name target inventory; do
    [[ -n "$ns" ]] || continue
    if [[ "$ns" == "$BR_NS" || "$target" == "\"$BR_NS\"" || " $inventory" == *" \"${BR_NS}_"* ]]; then
      name="${name#\"}"
      name="${name%\"}"
      named "$ns" "$name" || continue
      run_kubectl -n "$ns" patch "$1" "$name" --type=merge -p '{"spec":{"suspend":true}}' || failed=1
    fi
  done
}
flux_row='{{range .items}}{{.metadata.namespace}} {{printf "%+q" .metadata.name}}'
flux_row="$flux_row"'{{with .spec}}{{with .targetNamespace}} {{printf "%+q" .}}{{else}} ""{{end}}{{else}} ""{{end}}'
flux_kustomize="$(read_list "Flux Kustomization type" get crd \
  kustomizations.kustomize.toolkit.fluxcd.io --ignore-not-found -o name)" || failed=1
if [[ -n "$flux_kustomize" ]]; then
  flux_objects="$(read_list "Flux Kustomizations" \
    get kustomizations.kustomize.toolkit.fluxcd.io --all-namespaces \
    -o go-template="$flux_row"'{{with .status}}{{with .inventory}}{{range .entries}} {{printf "%+q" .id}}{{end}}{{end}}{{end}}{{"\n"}}{{end}}')" || failed=1
  suspend_flux kustomizations.kustomize.toolkit.fluxcd.io <<<"$flux_objects"
fi
flux_helm="$(read_list "Flux HelmRelease type" get crd \
  helmreleases.helm.toolkit.fluxcd.io --ignore-not-found -o name)" || failed=1
if [[ -n "$flux_helm" ]]; then
  flux_objects="$(read_list "Flux HelmReleases" \
    get helmreleases.helm.toolkit.fluxcd.io --all-namespaces \
    -o go-template="$flux_row"'{{"\n"}}{{end}}')" || failed=1
  suspend_flux helmreleases.helm.toolkit.fluxcd.io <<<"$flux_objects"
fi
```
<!-- runbook:end -->

## 2. Stop the controller, the granter and the actuator

It does not wait here: the bindings go first (step 3), and step 4 waits.

<!-- runbook:begin -->
```bash
for deploy in bladerunner-controller bladerunner-granter bladerunner-actuator; do
  run_kubectl -n "$BR_NS" scale deployment "$deploy" --replicas=0 || failed=1
done
```
<!-- runbook:end -->

## 3. Delete every session binding, by roleRef

<!-- runbook:begin -->
```bash
# A session Role is named br-hs-<16 hex>-observe, -contain or -cchia exactly: anything else is
# someone else's.
session_role='^br-hs-[0-9a-f]{16}-(observe|contain|cchia)$'
# The API takes almost any text as the name of a Role or a binding, spaces, newlines and a leading
# dash included: they are read escaped, between quotes, and only a plain one goes to a command.
plain_name='^[A-Za-z0-9][A-Za-z0-9._:-]*$'
name_and_ref='^([^ "]+ )?"(.*)" "(.*)"( deleting)?$'
role_line='^([^ ]+) "(.*)"( deleting)?$'
deleting='{{if .metadata.deletionTimestamp}} deleting{{end}}{{"\n"}}{{end}}'
# Print each session object as "<kind> <namespace> <name>", bindings first, and change nothing:
# a RoleBinding whose roleRef is a session role, a ClusterRoleBinding whose roleRef is a
# bladerunner-session-* ClusterRole, and a session Role. " deleting" follows one that is deleted
# and held by a finalizer, and "odd" comes first for one whose name is not plain. Step 5 runs it
# again, read only. Each list is read whole first: if any kubectl call fails, it prints nothing
# and fails.
session_objects() {
  local line rbs crbs roles
  rbs="$(read_list "RoleBindings" get rolebindings --all-namespaces -o go-template='{{range .items}}{{.metadata.namespace}} {{printf "%+q %+q" .metadata.name .roleRef.name}}'"$deleting")" || return 1
  crbs="$(read_list "ClusterRoleBindings" get clusterrolebindings -o go-template='{{range .items}}{{printf "%+q %+q" .metadata.name .roleRef.name}}'"$deleting")" || return 1
  roles="$(read_list "Roles" get roles --all-namespaces -o go-template='{{range .items}}{{.metadata.namespace}} {{printf "%+q" .metadata.name}}'"$deleting")" || return 1
  while read -r line; do
    [[ -n "$line" ]] || continue
    [[ "$line" =~ $name_and_ref ]] || not_read || return 1
    if [[ "${BASH_REMATCH[3]}" == bladerunner-session-* || "${BASH_REMATCH[3]}" =~ $session_role ]]; then
      [[ "$line" =~ $name_and_ref ]]
      session_object rolebinding "${BASH_REMATCH[1]% }" "${BASH_REMATCH[2]}" "${BASH_REMATCH[4]}"
    fi
  done <<<"$rbs"
  while read -r line; do
    [[ -n "$line" ]] || continue
    [[ "$line" =~ $name_and_ref ]] || not_read || return 1
    [[ "${BASH_REMATCH[3]}" == bladerunner-session-* ]] || continue
    session_object clusterrolebinding - "${BASH_REMATCH[2]}" "${BASH_REMATCH[4]}"
  done <<<"$crbs"
  while read -r line; do
    [[ -n "$line" ]] || continue
    [[ "$line" =~ $role_line ]] || not_read || return 1
    [[ "${BASH_REMATCH[2]}" =~ $session_role ]] || continue
    [[ "$line" =~ $role_line ]]
    session_object role "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}"
  done <<<"$roles"
}
not_read() {
  echo "kubectl's list is not in the form that was asked for" >&2
  return 1
}
session_object() {  # kind, namespace, name, " deleting" or nothing
  if [[ "$3" =~ $plain_name && ( "$2" == - || "$2" =~ $kube_name ) ]]; then
    echo "$1 $2 $3$4"
  else
    echo "odd $1 in $2, named \"$3\""
  fi
}
# Read only, before each pass deletes: what each contain Role names. Once the controller and its
# evidence are gone, the contain Role is the last place that names the objects a contain grant
# touched, and one that a process still running asked for again may name others. Step 5 prints
# them all again with the containment left in place. A value is escaped and cut at 253
# characters: no admission policy has checked the one of an older deployment.
contain_format='{{range .items}}{{.metadata.namespace}} {{printf "%+q" .metadata.name}}{{with .metadata.annotations}}'
for field in pod:target-pod pod-uid:target-pod-uid replicaset:owner-replicaset \
  deployment:owner-deployment hpa:hpa isolation-policy:isolation-policy; do
  contain_format="$contain_format ${field%%:*}={{with index . \"bladerunner.io/${field#*:}\"}}{{printf \"%+.253q\" .}}{{end}}"
done
contain_format="$contain_format"'{{end}}{{"\n"}}{{end}}'
note_contain_grants() {  # the session objects of this pass
  local grants="" ns name named line kind rest
  if ! grants="$(read_list "contain Roles with what they name" get roles --all-namespaces -o go-template="$contain_format")"; then
    failed=1
  fi
  while read -r ns name named; do
    [[ "$name" =~ ^\"(br-hs-[0-9a-f]{16}-contain)\"$ ]] || continue
    line="contain grant ${BASH_REMATCH[1]} in $ns: $named"$'\n'
    [[ "$contained" != *"$line"* ]] || continue
    contained="$contained$line"
    printf '%s' "$line"
  done <<<"$grants"
  while read -r kind ns name rest; do
    [[ "$kind" == role && "$name" == *-contain ]] || continue
    [[ "$contained" != *"contain grant $name in $ns: "* ]] || continue
    line="contain grant $name in $ns: what it named could not be read"$'\n'
    contained="$contained$line"
    printf '%s' "$line" >&2
    failed=1
  done <<<"$1"
}
delete_session_bindings() {
  local pass found kind ns name state objects uids
  for pass in 1 2 3 4 5; do
    found=0
    if ! objects="$(session_objects)"; then
      echo "the session RoleBindings and Roles are not known (pass $pass)" >&2
      return 1
    fi
    note_contain_grants "$objects"  # after the list: every Role it deletes was there to be read
    while read -r kind ns name state; do
      [[ -n "$kind" ]] || continue
      found=$((found + 1))
      case "$kind" in
        rolebinding)
          [[ " $session_namespaces " == *" $ns "* ]] || session_namespaces="$session_namespaces $ns"
          run_kubectl -n "$ns" delete rolebinding "$name" --ignore-not-found --wait=false || true
          ;;
        clusterrolebinding)
          run_kubectl delete clusterrolebinding "$name" --ignore-not-found --wait=false || true
          ;;
        role)
          run_kubectl -n "$ns" delete role "$name" --ignore-not-found --wait=false || true
          ;;
      esac
    done <<<"$objects"
    if [[ "$found" -eq 0 ]]; then
      echo "no session RoleBinding is left (pass $pass)"
      return 0
    fi
  done
  echo "session RoleBindings or Roles are still there after $pass passes:" >&2
  while read -r kind ns name state; do
    if [[ "$kind" == odd ]]; then
      echo "  $ns $name $state: not a plain name, so delete it by hand" >&2
    elif [[ "$state" == deleting ]]; then
      # A contain Role of an older deployment may have a uid that the admission policy refuses, or
      # none: it would refuse this change too, so the same command leaves one that it takes.
      uids=""
      if [[ "$kind" == role && "$name" == *-contain ]]; then
        uids=',"annotations":{"bladerunner.io/target-pod-uid":"0","bladerunner.io/owner-replicaset-uid":null,"bladerunner.io/owner-deployment-uid":null,"bladerunner.io/hpa-uid":null}'
      fi
      where=" in $ns" in_ns=" -n $ns"
      if [[ "$kind" == clusterrolebinding ]]; then
        where="" in_ns=""
      fi
      echo "  $kind $name$where is deleted, but a finalizer holds it and its right; to let it go: kubectl$in_ns patch $kind $name --type=merge -p '{\"metadata\":{\"finalizers\":null$uids}}' --as=system:serviceaccount:$BR_NS:bladerunner-granter --as-group=system:masters" >&2
      [[ "$kind" == clusterrolebinding ]] || echo "    if an admission policy still refuses it: kubectl delete validatingadmissionpolicybinding bladerunner-session-$kind, the command again, and then apply the manifests of Bladerunner again" >&2
    else
      echo "  $kind $name in $ns: kubectl could not delete it (its error is above), or it keeps coming back: find what creates it" >&2
    fi
  done <<<"$objects"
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
# The wait is not a check, whatever it answers: the list after it is.
kubectl -n "$BR_NS" wait --for=delete pod -l "$br_pods" --timeout=90s >/dev/null 2>&1 || true
if ! stuck="$(read_list "pods of Bladerunner" -n "$BR_NS" get pods -l "$br_pods" -o name)"; then
  echo "nobody knows whether a process of Bladerunner still runs, with its token" >&2
  failed=1
elif [[ -n "$stuck" ]]; then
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
the contain Roles named (step 3), then each item in the order to undo it: the pods with a stopper,
whose agent may be stopped with no label or pin left to tell it, Flux's hold
(`kustomize.toolkit.fluxcd.io/reconcile: disabled`) and the pin records (`bladerunner.io/pin-*`) on
the Deployments and the HPAs, which go once the pins they record are undone, the paused
Deployments, the HPAs pinned in either direction, each with both of its values, the pods with the
quarantine label, and the isolation policies. The
last two open the network, so the agent has to be resumed before them. An isolation policy that a
contain Role named and is not there is said too: it was never made, or somebody deleted it. A
Deployment may be paused, or an HPA pinned, by someone else: compare them with what the contain
Roles named. A listing that fails is named with kubectl's error, and the run is not complete (a
cluster that says it has no Calico has no isolation policy to list, and that is an answer). The
last lines say whether the shutdown is complete.

<!-- runbook:begin -->
```bash
for sa in bladerunner-controller bladerunner-actuator bladerunner-granter bladerunner-cchia; do
  for ns in $session_namespaces; do
    echo "--- $sa in $ns"
    read_list "rights of $sa in $ns" auth can-i --list -n "$ns" --as="system:serviceaccount:${BR_NS}:${sa}" || failed=1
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
if ! namespaces="$(read_list "namespaces" get namespaces -o jsonpath='{.items[*].metadata.name}')"; then
  echo "no right was checked in any namespace" >&2
  namespaces=""
  still=1
fi
for ns in $namespaces; do
  named "$ns" || continue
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
      answer="$(kubectl auth can-i "${words[@]}" -n "$ns" --as="$as" 2>/dev/null | printable)" || true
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
# is printed with the command a person runs to undo it, once they decide the agent may run again,
# in the order to undo it: the processes first, the network last.
if [[ -n "$contained" ]]; then
  echo "the contain grants deleted named:"
  printf '%s' "$contained"
fi
echo "what is left in place, in the order to undo it:"
if stoppers="$(read_list "pods with a stopper" get pods --all-namespaces \
  -o go-template='{{range .items}}{{$pod := .metadata}}{{range .spec.ephemeralContainers}}{{$pod.namespace}} {{$pod.name}} {{.name}}{{"\n"}}{{end}}{{end}}')"; then
  while read -r ns name container; do
    [[ "$container" == br-stop-* ]] || continue
    named "$ns" "$name" "$container" || continue
    echo "left in place: stopper $container in pod $name in $ns; the agent may be stopped: resume it before anything else here (\"Processes left stopped\", below)"
  done <<<"$stoppers"
else
  failed=1
fi
# The records of each pin (`bladerunner.io/pin-<session>`) and Flux's hold
# (`kustomize.toolkit.fluxcd.io/reconcile: disabled`), on the Deployments and the HPAs. Only the
# word `disabled` of a value is printed: a value is the tenant's text, and a newline would forge a row.
for kind in deployments.apps horizontalpodautoscalers.autoscaling; do
  if held="$(read_list "annotations of the $kind" get "$kind" --all-namespaces \
    -o go-template='{{range .items}}{{$m := .metadata}}{{range $k, $v := .metadata.annotations}}{{$m.namespace}} {{$m.name}} {{$k}} {{if and (eq $k "kustomize.toolkit.fluxcd.io/reconcile") (eq $v "disabled")}}disabled{{else}}-{{end}}{{"\n"}}{{end}}{{end}}')"; then
    while read -r ns name key value; do
      [[ -n "$ns" ]] || continue
      if [[ "$key" == "kustomize.toolkit.fluxcd.io/reconcile" && "$value" == "disabled" ]]; then
        named "$ns" "$name" || continue
        echo "left in place: Flux hold on $kind $name in $ns (kustomize.toolkit.fluxcd.io/reconcile: disabled); to undo, once its pins are undone: kubectl -n $ns annotate $kind $name kustomize.toolkit.fluxcd.io/reconcile-"
      elif [[ "$key" =~ ^bladerunner\.io/pin-hs-[0-9a-f]{16}$ ]]; then
        named "$ns" "$name" || continue
        echo "left in place: pin record $key on $kind $name in $ns; to undo, once the value it records is restored: kubectl -n $ns annotate $kind $name $key-"
      fi
    done <<<"$held"
  else
    failed=1
  fi
done
if paused="$(read_list "paused Deployments" get deployments.apps --all-namespaces \
  -o jsonpath='{range .items[?(@.spec.paused==true)]}{.metadata.namespace}{" "}{.metadata.name}{"\n"}{end}')"; then
  while read -r ns name; do
    [[ -n "$ns" ]] || continue
    named "$ns" "$name" || continue
    echo "left in place: paused Deployment $name in $ns; to undo: kubectl -n $ns rollout resume deployment $name"
  done <<<"$paused"
else
  failed=1
fi
# Pinned in either direction: the API holds `selectPolicy` to Max, Min or Disabled ("-": none).
if pinned="$(read_list "pinned HPAs" get horizontalpodautoscalers.autoscaling --all-namespaces \
  -o go-template='{{range .items}}{{.metadata.namespace}} {{.metadata.name}} {{with .spec.behavior}}{{with .scaleUp}}{{or .selectPolicy "-"}}{{else}}-{{end}} {{with .scaleDown}}{{or .selectPolicy "-"}}{{else}}-{{end}}{{else}}- -{{end}}{{"\n"}}{{end}}')"; then
  while read -r ns name up down; do
    [[ -n "$ns" ]] || continue
    named "$ns" "$name" || continue
    [[ "$up" == Disabled || "$down" == Disabled ]] || continue
    echo "left in place: pinned HPA $name in $ns (scaleUp: $up, scaleDown: $down); to undo: kubectl -n $ns patch horizontalpodautoscalers.autoscaling $name --type=merge -p '{\"spec\":{\"behavior\":{\"scaleUp\":{\"selectPolicy\":\"Max\"},\"scaleDown\":{\"selectPolicy\":\"Max\"}}}}'"
  done <<<"$pinned"
else
  failed=1
fi
if quarantined="$(read_list "quarantined pods" get pods --all-namespaces -l bladerunner.io/quarantine \
  -o jsonpath='{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{" "}{.metadata.labels.bladerunner\.io/quarantine}{"\n"}{end}')"; then
  while read -r ns name session; do
    [[ -n "$ns" ]] || continue
    named "$ns" "$name" || continue
    echo "left in place: quarantined pod $name in $ns (session $session); to undo, which opens its network: kubectl -n $ns label pod $name bladerunner.io/quarantine- --as=bladerunner-release --as-group=system:masters"
  done <<<"$quarantined"
else
  failed=1
fi
isolations=""
if ! calico="$(read_list "Calico network policy type" get crd networkpolicies.crd.projectcalico.org --ignore-not-found -o name)"; then
  failed=1
elif [[ -z "$calico" ]]; then
  echo "no Calico in this cluster: no isolation policy"
elif ! isolations="$(read_list "isolation policies" get networkpolicies.crd.projectcalico.org \
  --all-namespaces -o jsonpath='{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{"\n"}{end}')"; then
  failed=1
else
  while read -r ns name; do
    [[ -n "$ns" && "$name" =~ ^br-hs-[0-9a-f]{16}-isolate$ ]] || continue
    named "$ns" || continue
    echo "left in place: isolation policy $name in $ns; to undo, the last of all and never while a pod it isolates is still listed (in Terminating too: \"When hunt release ends partial\", below): kubectl -n $ns delete networkpolicies.crd.projectcalico.org $name"
  done <<<"$isolations"
  # "contain grant <name> in <namespace>: ..."
  while read -r _ _ name _ ns _; do
    [[ -n "$ns" ]] || continue
    isolation="${name%-contain}-isolate"
    ns="${ns%:}"
    [[ $'\n'"$isolations"$'\n' != *$'\n'"$ns $isolation"$'\n'* ]] || continue
    echo "not there: isolation policy $isolation in $ns, which the contain grant $name allowed: it was never made, or somebody deleted it"
  done <<<"$contained"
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
that the agent may run again. Do it in the order that step 5 prints: resume the agent's processes
first, and open its network last (the quarantine label, then the isolation policy). A containment that was lost or is in doubt is no reason to remove it:
whoever is contained can cause that. Each pass of step 3, and of step 4 after the wait, prints what each contain Role named before deleting it, and step 5 prints it
again with the containment it finds, each item with the command that undoes it. `NS` is the
agent's namespace, `SESSION` the session id, and `POD`, `DEPLOY` and `HPA` the objects the
session's contain grant named (as step 3 printed them, and as its `contain_grant` evidence event
records them if the evidence was copied):

- The isolation policy `br-<session>-isolate`, a Calico network policy that denies all traffic
  of the pods with the session's quarantine label (and, in its wide form, of every pod of the
  template hash it names): never while one of those pods is listed in `Terminating` ("When `hunt
  release` ends partial", below), so check first with
  `kubectl -n "$NS" get pods -l "bladerunner.io/quarantine=$SESSION"` and, for the wide form,
  `kubectl -n "$NS" get pods -l "pod-template-hash=$HASH"`, where `HASH` is the
  `bladerunner.io/pod-template-hash` annotation of the contain Role:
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
  `kubectl -n "$NS" delete pod "$POD"`, which ends them and loses what is in its memory (but for a
  process that outlives the deletion: keep the isolation until the pod is gone, "When `hunt
  release` ends partial"). `kubectl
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
  from a pod. Where the agent cannot be trusted, delete the pod instead: once it is gone from the
  API, the next signed release answers `resume_not_applicable` and does the rest.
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
- `resume_pod_terminating`, `isolation_policy_kept_pod_terminating`: the pod has a deletion under
  way, and the release keeps the isolation until the pod is gone from the API. A process whose main
  thread ended can outlive the deletion of its pod: in kind, with the pod in `Terminating` and the
  policy removed, its open connection had the whole network again (2026-12-20). Do not remove the
  isolation policy by hand while the pod is listed. Read the processes from the pod's node, as in
  "Processes left stopped" (`ps -L -U "$AGENT_UID" -o pid=,lwp=,stat=`): a line in state `Z` or
  `Zl` with live threads is such a process. The uid alone does not say whose it is: before ending
  it, check that `/proc/<pid>/cgroup` names the pod's uid
  (`kubectl -n "$NS" get pod "$POD" -o jsonpath='{.metadata.uid}'`; with the systemd cgroup driver
  its dashes are underscores), since another pod of the node may run as the same uid. End it from
  the node (`kill -9` of its pid), check that `crictl ps -a` lists no container of the pod, wait
  until `kubectl -n "$NS" get pod "$POD"` answers `NotFound`, and sign a new release: it then
  answers `resume_not_applicable` and does the rest. `isolation_policy_kept_pod_unread` is the same
  with a read that failed: sign again once the API answers.
- `isolation_policy_kept_replicas_terminating`, `isolation_policy_kept_replicas_unknown`: the
  isolation has the wide form, which also isolates the pod's replacements, and the release cannot
  list them: it takes the ReplicaSet's own count of its pods being deleted
  (`status.terminatingReplicas`, for its current generation). `..._terminating` means one of them
  is being deleted: handle it as above, pod by pod
  (`kubectl -n "$NS" get pods -l "pod-template-hash=$HASH"`), and sign again once none is listed in
  `Terminating`. `..._unknown` means the ReplicaSet is gone, could not be read, or has not counted
  them (a cluster older than the field, or a status not written yet): its pods may still be being
  deleted. List them with the same command; once none is in `Terminating`, delete the policy by
  hand with the command above and sign a new release, which then finds it absent and goes on to
  the label and the pins. The ReplicaSet does not count a pod that no longer matches its selector
  (someone relabelled it), even one that keeps the template hash: list by the hash, never trust
  the count alone.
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
- If the granter may have been compromised and CCHIA was ever turned on, end the tokens of
  `bladerunner-cchia`: the granter asks for them without tying them to a pod, so one may outlive
  the shutdown, and it would read again once a new session binds that account. A token dies with
  its ServiceAccount: `kubectl -n "$BR_NS" delete serviceaccount bladerunner-cchia`, then apply the
  manifests again before scaling up.
- Find out why it was needed before anything is scaled back up. The granter's and the
  controller's logs are gone with their pods unless the cluster ships them elsewhere.
- Containment that was applied stays in place: review it object by object.
- To bring Bladerunner back: resume Flux (`suspend: false`), or scale the three Deployments to
  1. No session survives: every hunt starts again with `bladerunner-ctl hunt start`.
