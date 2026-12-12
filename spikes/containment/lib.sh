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
# The binaries of this OS: under Git Bash on Windows the Linux kind cannot run (Exec format error).
case "$(uname -s)" in
  MINGW* | MSYS* | CYGWIN*) _tool_os=windows _tool_dir=win _exe=.exe ;;
  *) _tool_os=linux _tool_dir=linux _exe= ;;
esac
KIND="$(tool kind "kind-$_tool_os-amd64" "${KIND-$REPO_DIR/.tools/$_tool_dir/kind$_exe}")"
KUBECTL="$(tool kubectl "kubectl-$_tool_os-amd64" "${KUBECTL-$(command -v kubectl || true)}")"
# guard.py runs kind from Python, which needs a native path on Windows.
if [ "$_tool_os" = windows ]; then KIND="$(cygpath -m "$KIND")"; fi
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
