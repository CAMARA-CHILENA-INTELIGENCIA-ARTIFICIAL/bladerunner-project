#!/usr/bin/env bash
# Create the br-spike cluster: kind (node by digest), Calico, metrics-server,
# Flux (source + kustomize controllers) and the in-cluster registry, every
# manifest and image verified against pins.json first. Idempotent.
source "$(dirname "$0")/lib.sh"

[ "$CLUSTER" = "br-spike" ] || die "up.sh only creates br-spike"
mkdir -p "$RESULTS"
"$PY" -I "$REPO_DIR/scripts/k8s_pins.py" "$PINS"

if ! "$KIND" get clusters | grep -qx "$CLUSTER"; then
  bootstrap="$(mktemp -d "${TMPDIR:-/tmp}/br-kind-XXXXXX")"
  # kind writes its kubeconfig here, never to ~/.kube/config.
  "$KIND" create cluster --kubeconfig "$bootstrap/kubeconfig" \
    --config "$SPIKE_DIR/cluster/kind.yaml" --wait 0s
fi
use_cluster

rendered="$(mktemp -d "${TMPDIR:-/tmp}/br-render-XXXXXX")/rendered.yaml"
k kustomize "$SPIKE_DIR/cluster" > "$rendered"
"$PY" -I "$REPO_DIR/scripts/k8s_pins.py" "$PINS" --rendered "$rendered"
k apply --server-side --force-conflicts -f "$rendered" >/dev/null

k -n kube-system rollout status ds/calico-node --timeout=300s
k -n kube-system rollout status deploy/calico-kube-controllers --timeout=300s
k wait --for=condition=Ready nodes --all --timeout=300s
k -n kube-system rollout status deploy/metrics-server --timeout=300s
k -n flux-system rollout status deploy/source-controller --timeout=300s
k -n flux-system rollout status deploy/kustomize-controller --timeout=300s
k -n spike-registry rollout status deploy/registry --timeout=300s
echo "br-spike is up (KUBECONFIG=$KUBECONFIG)"
