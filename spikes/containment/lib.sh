# Shared helpers for the spike's bash scripts (sourced, not executed).
# shellcheck shell=bash
set -euo pipefail

SPIKE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SPIKE_DIR/../.." && pwd)"
CLUSTER="${CLUSTER:-br-spike}"
PINS="$SPIKE_DIR/pins.json"
RESULTS="$SPIKE_DIR/results"
PY="${PYTHON:-python3}"

source "$SPIKE_DIR/tools.sh"

# kind and kubectl: a local candidate is used only if its sha256 is the pinned
# one; KIND="" or KUBECTL="" (or an unpinned candidate) means the pinned
# download. flux's archive is verified, the extracted binary is recorded (its
# own sha256 is not published).
KIND="$(tool kind kind-linux-amd64 "${KIND-$REPO_DIR/.tools/linux/kind}")"
KUBECTL="$(tool kubectl kubectl-linux-amd64 "${KUBECTL-$(command -v kubectl || true)}")"
export KIND KUBECTL

flux_bin() {
  if [ -n "${FLUX:-}" ] && [ -x "$FLUX" ]; then echo "$FLUX"; return; fi
  tool flux flux-linux-amd64.tar.gz ""
}

# Isolated kubeconfig for the cluster, guarded to kind-br-spike / kind-bladerunner (D4).
use_cluster() {
  KUBECONFIG="$(KIND="$KIND" "$PY" -I "$SPIKE_DIR/guard.py" kubeconfig "$CLUSTER")" \
    || die "context guard refused cluster $CLUSTER"
  export KUBECONFIG
  "$PY" -I "$SPIKE_DIR/guard.py" check "$KUBECONFIG" >/dev/null || die "context guard"
  [ "$("$KUBECTL" --kubeconfig "$KUBECONFIG" config current-context)" = "kind-$CLUSTER" ] || die "kubectl context mismatch"
}

k() { "$KUBECTL" --context "kind-$CLUSTER" "$@"; }
