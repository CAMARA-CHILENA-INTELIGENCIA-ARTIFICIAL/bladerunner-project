# Shared helpers for the spike's bash scripts (sourced, not executed).
# shellcheck shell=bash
set -euo pipefail

SPIKE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SPIKE_DIR/../.." && pwd)"
CLUSTER="${CLUSTER:-br-spike}"
PINS="$SPIKE_DIR/pins.json"
RESULTS="$SPIKE_DIR/results"
PY="${PYTHON:-python3}"

die() { echo "FAIL: $*" >&2; exit 1; }

pin_sha() {  # pin_sha <downloads key>
  "$PY" -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["downloads"][sys.argv[2]]["sha256"].removeprefix("sha256:"))' "$PINS" "$1"
}
pin_url() {
  "$PY" -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["downloads"][sys.argv[2]]["url"])' "$PINS" "$1"
}

check_sha() {  # check_sha <file> <sha256>
  local got
  got="$(sha256sum "$1" | cut -c1-64)"
  [ "$got" = "$2" ] || die "sha256 of $1 is $got, pinned $2"
}

# tool <name> <downloads key> <existing candidate>: echo a verified binary path.
tool() {
  local name="$1" key="$2" candidate="$3" sha
  sha="$(pin_sha "$key")"
  if [ -n "$candidate" ] && [ -x "$candidate" ]; then
    check_sha "$candidate" "$sha"
    echo "$candidate"
    return
  fi
  local dir
  dir="$(mktemp -d "${TMPDIR:-/tmp}/br-$name-XXXXXX")"
  curl -fsSL -o "$dir/$name.download" "$(pin_url "$key")"
  check_sha "$dir/$name.download" "$sha"
  if [[ "$key" == *.tar.gz ]]; then
    tar -xzf "$dir/$name.download" -C "$dir" "$name"
  else
    mv "$dir/$name.download" "$dir/$name"
  fi
  chmod 0755 "$dir/$name"
  echo "$dir/$name"
}

# kind: verified binary. flux's archive is verified, the extracted binary is
# recorded (its own sha256 is not published).
KIND="$(tool kind kind-linux-amd64 "${KIND:-$REPO_DIR/.tools/linux/kind}")"
KUBECTL="$(tool kubectl kubectl-linux-amd64 "${KUBECTL:-$(command -v kubectl || true)}")"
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
  [ "$("$KUBECTL" config current-context)" = "kind-$CLUSTER" ] || die "kubectl context mismatch"
}

k() { "$KUBECTL" --context "kind-$CLUSTER" "$@"; }
