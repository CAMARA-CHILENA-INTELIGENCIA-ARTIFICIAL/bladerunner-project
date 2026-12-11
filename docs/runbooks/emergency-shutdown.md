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
2. Scales the controller, the granter and the actuator to 0 and waits until their pods are gone.
   The engine runs in the controller pod, so it stops too.
3. Deletes every RoleBinding whose `roleRef` is a `bladerunner-session-*` role, in every
   namespace. It goes by `roleRef`, not by label: a binding that lost or never had the
   `bladerunner.io/session` label is still found. It deletes until none is left.
4. Checks with `kubectl auth can-i` that the controller and actuator ServiceAccounts hold no
   session right in any namespace.

What it does **not** do:

- It does not delete the ServiceAccounts or the bindings the deployment starts with (the
  controller's read-only bindings, the granter's and the actuator's roles). They hold no session
  right, and keeping them lets the deployment come back with a plain scale-up once it is safe.
- It **does not revert containment**. Like an abort (`docs/decisions.md`, "Does abort revert
  containment? No; revert is a separate command"), shutting Bladerunner down leaves any
  quarantine label, network isolation or scale-down in place on the agent's objects. Undoing a
  containment is a separate decision for a person.
- The evidence of open sessions lives in an `emptyDir` of the controller pod in M1: scaling the
  pod to 0 loses it. Copy it first with `kubectl cp -c engine` if there is time and the pod is
  trusted enough to read.

The blocks below are run as written, one after the other, by
`tests/integration/test_runbook_kind.py` with `bash -euo pipefail`. Run them in one shell.

## 1. Settings and Flux

<!-- runbook:begin -->
```bash
BR_NS="${BR_NS:-bladerunner-system}"
flux_kustomize="$(kubectl api-resources --api-group=kustomize.toolkit.fluxcd.io -o name 2>/dev/null || true)"
if [[ -n "$flux_kustomize" ]]; then
  while read -r ns name target inventory; do
    [[ -n "$ns" ]] || continue
    if [[ "$ns" == "$BR_NS" || "$target" == "$BR_NS" || " $inventory " == *"${BR_NS}_"* ]]; then
      kubectl -n "$ns" patch kustomizations.kustomize.toolkit.fluxcd.io "$name" \
        --type=merge -p '{"spec":{"suspend":true}}'
    fi
  done < <(kubectl get kustomizations.kustomize.toolkit.fluxcd.io --all-namespaces \
    -o jsonpath='{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{" "}{.spec.targetNamespace}{" - "}{.status.inventory.entries[*].id}{"\n"}{end}')
fi
flux_helm="$(kubectl api-resources --api-group=helm.toolkit.fluxcd.io -o name 2>/dev/null || true)"
if [[ -n "$flux_helm" ]]; then
  while read -r ns name target; do
    [[ -n "$ns" ]] || continue
    if [[ "$ns" == "$BR_NS" || "$target" == "$BR_NS" ]]; then
      kubectl -n "$ns" patch helmreleases.helm.toolkit.fluxcd.io "$name" \
        --type=merge -p '{"spec":{"suspend":true}}'
    fi
  done < <(kubectl get helmreleases.helm.toolkit.fluxcd.io --all-namespaces \
    -o jsonpath='{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{" "}{.spec.targetNamespace}{"\n"}{end}')
fi
```
<!-- runbook:end -->

## 2. Stop the controller, the granter and the actuator

<!-- runbook:begin -->
```bash
for deploy in bladerunner-controller bladerunner-granter bladerunner-actuator; do
  kubectl -n "$BR_NS" scale deployment "$deploy" --replicas=0
done
for deploy in bladerunner-controller bladerunner-granter bladerunner-actuator; do
  kubectl -n "$BR_NS" wait --for=delete pod -l "app.kubernetes.io/name=$deploy" --timeout=180s \
    >/dev/null 2>&1 || true
  left="$(kubectl -n "$BR_NS" get pods -l "app.kubernetes.io/name=$deploy" -o name)"
  if [[ -n "$left" ]]; then
    echo "still running: $left" >&2
    exit 1
  fi
done
```
<!-- runbook:end -->

## 3. Delete every session RoleBinding, by roleRef

<!-- runbook:begin -->
```bash
session_namespaces=""
for pass in 1 2 3 4 5; do
  found=0
  while read -r ns name role; do
    [[ -n "$ns" ]] || continue
    case "$role" in
      bladerunner-session-*)
        found=$((found + 1))
        [[ " $session_namespaces " == *" $ns "* ]] || session_namespaces="$session_namespaces $ns"
        kubectl -n "$ns" delete rolebinding "$name" --ignore-not-found --wait=false
        ;;
    esac
  done < <(kubectl get rolebindings --all-namespaces \
    -o jsonpath='{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{" "}{.roleRef.name}{"\n"}{end}')
  if [[ "$found" -eq 0 ]]; then
    echo "no session RoleBinding is left (pass $pass)"
    break
  fi
  if [[ "$pass" -eq 5 ]]; then
    echo "session RoleBindings keep coming back: find what creates them" >&2
    exit 1
  fi
done
```
<!-- runbook:end -->

## 4. Verify: no session right is left

`can-i --list` prints what each ServiceAccount may do in the namespaces that had a session
binding; the checks after it fail the runbook if a session right is still there, in any
namespace.

<!-- runbook:begin -->
```bash
for sa in bladerunner-controller bladerunner-actuator; do
  for ns in $session_namespaces; do
    echo "--- $sa in $ns"
    kubectl auth can-i --list -n "$ns" --as="system:serviceaccount:${BR_NS}:${sa}"
  done
done
still=0
for ns in $(kubectl get namespaces -o jsonpath='{.items[*].metadata.name}'); do
  for sa in bladerunner-controller bladerunner-actuator; do
    as="system:serviceaccount:${BR_NS}:${sa}"
    for right in "get pods --subresource=log" "patch pods --subresource=ephemeralcontainers" \
      "patch pods" "patch deployments.apps" "create networkpolicies.networking.k8s.io"; do
      read -r -a words <<<"$right"
      if [[ "$(kubectl auth can-i "${words[@]}" -n "$ns" --as="$as" 2>/dev/null || true)" == "yes" ]]; then
        echo "$sa may still $right in $ns" >&2
        still=1
      fi
    done
  done
done
if [[ "$still" -ne 0 ]]; then
  exit 1
fi
echo "no session right is left"
```
<!-- runbook:end -->

## After the shutdown

- Find out why it was needed before anything is scaled back up. The granter's and the
  controller's logs are gone with their pods unless the cluster ships them elsewhere.
- Containment that was applied stays in place: review it object by object.
- To bring Bladerunner back: resume Flux (`suspend: false`), or scale the three Deployments to
  1. No session survives: every hunt starts again with `bladerunner-ctl hunt start`.
