#!/usr/bin/env bash
# A real Flux on kind-bladerunner for the optional check tests/integration/flux_kind.py, which calls
# both: flux.sh up | flux.sh down. After up.sh. Not a part of the product nor of the gate.
#
# up installs source-controller and kustomize-controller (flux-system) and a registry for their
# source (br-flux), each image by its pinned digest: the first time the node downloads them, about
# 165 MB. While it is there Flux is an administrator of the cluster and widens the roles admin, edit
# and view, so nothing else should be running there.
# down removes all of it, with the workloads that Flux applied from br-flux, and fails unless the
# cluster is as up found it. It can be run again. It does not remove what the product left on a
# contained target: if the check's process died, run `python -m tests.integration.flux_kind`, which
# removes that and then calls down.
source "$(dirname "$0")/lib.sh"
[ "$#" -eq 1 ] && [[ "$1" == up || "$1" == down ]] || die "usage: flux.sh up|down"
verb="$1"
resolve_tools
cluster_exists || die "there is no cluster $CLUSTER: run deploy/kind/up.sh first"
use_cluster
keep_kubeconfig
BEFORE="$(dirname "$KEPT_KUBECONFIG")/flux-before.txt"
OURS=br-flux
KUSTOMIZATIONS=kustomizations.kustomize.toolkit.fluxcd.io
SOURCES=ocirepositories.source.toolkit.fluxcd.io
work="$(scratch)"
trap 'rm -rf "$work"' EXIT
"$PYTHON" -I "$(native "$REPO_DIR/deploy/kind/flux_manifests.py")" \
  "$(native "$REPO_DIR/spikes/containment")" > "$work/flux.yaml"

# What Flux or the check could leave: names, and the content of what Flux widens or could edit.
inventory() {
  k get namespaces,customresourcedefinitions,clusterroles,clusterrolebindings -o name
  k get clusterrole admin edit view -o jsonpath='{range .items[*]}{.metadata.name} {.rules}{"\n"}{end}'
  k get validatingadmissionpolicies,validatingadmissionpolicybindings \
    -o jsonpath='{range .items[*]}{.kind} {.metadata.name} {.metadata.resourceVersion}{"\n"}{end}'
  k -n agents get deployments,horizontalpodautoscalers,pods,roles,rolebindings,networkpolicies.networking.k8s.io,networkpolicies.crd.projectcalico.org -o name
  k -n bladerunner-system get pods \
    -o jsonpath='{range .items[*]}{.metadata.name} {.status.containerStatuses[*].restartCount}{"\n"}{end}'
}

if [ "$verb" = up ]; then
  [ ! -e "$BEFORE" ] || die "an earlier run was not taken down: bash deploy/kind/flux.sh down"
  for namespace in "$OURS" flux-system; do
    [ -z "$(k get namespace "$namespace" --ignore-not-found -o name)" ] \
      || die "the namespace $namespace is already there, and is not this script's to change"
  done
  inventory | tr -d '\r' > "$work/before.txt"
  cp "$work/before.txt" "$BEFORE"
  k create -f "$(native "$work/flux.yaml")" >/dev/null
  k -n "$OURS" rollout status deploy/registry --timeout=300s
  k -n flux-system rollout status deploy/source-controller --timeout=300s
  k -n flux-system rollout status deploy/kustomize-controller --timeout=300s
  echo "Flux is up (context $CONTEXT)"
  exit 0
fi

if [ ! -e "$BEFORE" ]; then
  for namespace in "$OURS" flux-system; do
    [ -z "$(k get namespace "$namespace" --ignore-not-found -o name)" ] \
      || die "the namespace $namespace is there and no flux.sh up says it made it: left as it is"
  done
  echo "Flux is down (context $CONTEXT): there was nothing to remove"
  exit 0
fi
# While its controllers run: they take their finalizers off.
for kind in "$KUSTOMIZATIONS" "$SOURCES"; do
  if [ -n "$(k get customresourcedefinition "$kind" --ignore-not-found -o name)" ]; then
    k -n "$OURS" delete "$kind" --all --timeout=120s
  fi
done
# What was held when its Kustomization went stays: Flux does not delete it.
k -n agents delete deployments,horizontalpodautoscalers \
  -l "kustomize.toolkit.fluxcd.io/namespace=$OURS" --ignore-not-found --cascade=foreground --timeout=120s
k delete -f "$(native "$work/flux.yaml")" --ignore-not-found --timeout=200s >/dev/null
for _ in $(seq 30); do  # the roles admin, edit and view take a moment
  inventory | tr -d '\r' > "$work/after.txt"
  if cmp -s "$BEFORE" "$work/after.txt"; then
    rm -f "$BEFORE"
    echo "Flux is down and the cluster is as it was (context $CONTEXT)"
    exit 0
  fi
  sleep 2
done
diff "$BEFORE" "$work/after.txt" >&2 || true
die "the cluster is not as flux.sh up found it (the lines above). Once it is looked at: rm $BEFORE"
