# Shared helpers of the kind-bladerunner scripts (sourced, not executed). Design D3 and D4.
# shellcheck shell=bash
set -euo pipefail

KIND_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$KIND_DIR/../.." && pwd)"
# The third-party pins are the spike's: kind, kubectl, the node and Calico (scripts/k8s_pins.py).
PINS="$REPO_DIR/spikes/containment/pins.json"
GUARD="$REPO_DIR/spikes/containment/guard.py"
# The one file up.sh keeps: the isolated kubeconfig the integration tests can be given
# (BLADERUNNER_IT_KUBECONFIG). .tools/ is excluded from git.
KEPT_KUBECONFIG="$REPO_DIR/.tools/kind-bladerunner/kubeconfig"
# And the test agent as up.sh rendered it (its image by digest): the cluster demo and the
# integration tests recreate benign-agent from it, since a pod holds one sensor at a time (W1).
KEPT_AGENT="$REPO_DIR/.tools/kind-bladerunner/test-agent.yaml"
# The arena as arena.sh rendered it (its image by digest, no Secret in it).
KEPT_ARENA="$REPO_DIR/.tools/kind-bladerunner/arena.yaml"
# The kind test signer: an ed25519 key that exists only on kind, never under policies/.
SIGNER_DIR="$REPO_DIR/.tools/kind-bladerunner/signer"

# The repository's venv of this OS. On WSL the Windows venv is executable by interop but cannot
# read the /mnt/c paths the scripts pass, so .venv/Scripts/python.exe is taken only on Windows.
if [ -z "${PYTHON:-}" ]; then
  case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) candidate="$REPO_DIR/.venv/Scripts/python.exe" ;;
    *) candidate="$REPO_DIR/.venv/bin/python" ;;
  esac
  if [ -x "$candidate" ]; then PYTHON="$candidate"; fi
fi
PYTHON="${PYTHON:-python3}"
PY="$PYTHON"
source "$REPO_DIR/spikes/containment/tools.sh"

# The tools of this OS: Git Bash on Windows runs the Windows binaries, Linux (CI) the Linux ones.
case "$(uname -s)" in
  MINGW* | MSYS* | CYGWIN*) TOOL_OS=windows TOOLS_DIR="$REPO_DIR/.tools/win" EXE=.exe ;;
  Linux) TOOL_OS=linux TOOLS_DIR="$REPO_DIR/.tools/linux" EXE= ;;
  *) die "unsupported OS: $(uname -s)" ;;
esac
KIND_KEY="kind-$TOOL_OS-amd64"
KUBECTL_KEY="kubectl-$TOOL_OS-amd64"

# A path the native tools read (C:/... on Windows).
native() {
  if [ "$TOOL_OS" = windows ]; then cygpath -m "$1"; else echo "$1"; fi
}

# The checkout's cluster, from the guard: bladerunner, or bladerunner-c in a second local checkout
# whose .tools/kind-cluster names it (anything else fails closed, and pipefail stops the script).
CLUSTER="$("$PYTHON" -I "$GUARD" cluster "$(native "$REPO_DIR")" | tr -d '\r')"
CONTEXT="kind-$CLUSTER"

# pinned <name> <downloads key> <candidate>: a binary whose sha256 is the pinned one. The
# candidate (a variable, the copy under .tools/ or the one on PATH) is used only if it matches;
# otherwise the pinned download, kept under .tools/<os>/ for the next run (excluded from git).
pinned() {
  local name="$1" key="$2" candidate="$3" cached="$TOOLS_DIR/$1$EXE" got
  if [ -z "$candidate" ]; then
    if [ -x "$cached" ]; then candidate="$cached"; else candidate="$(command -v "$name$EXE" || true)"; fi
  fi
  got="$(tool "$name" "$key" "$candidate")"
  if [ "$got" != "$candidate" ]; then
    mkdir -p "$TOOLS_DIR"
    cp "$got" "$cached.partial" && chmod 0755 "$cached.partial" && mv -f "$cached.partial" "$cached"
    got="$cached"
  fi
  native "$got"
}

resolve_tools() {
  KIND="$(pinned kind "$KIND_KEY" "${KIND:-}")"
  KUBECTL="$(pinned kubectl "$KUBECTL_KEY" "${KUBECTL:-}")"
  export KIND KUBECTL
}

# An isolated kubeconfig of kind-bladerunner, from the guard: in a temporary folder, never the
# user's own kubeconfig, and only if its context is kind-bladerunner.
use_cluster() {
  KUBECONFIG="$(KIND="$KIND" "$PYTHON" -I "$GUARD" kubeconfig "$CLUSTER")" \
    || die "context guard refused cluster $CLUSTER"
  KUBECONFIG="$(printf '%s' "$KUBECONFIG" | tr -d '\r')"
  export KUBECONFIG
  [ "$("$PYTHON" -I "$GUARD" check "$KUBECONFIG" | tr -d '\r')" = "$CONTEXT" ] || die "context guard"
  [ "$("$KUBECTL" --context "$CONTEXT" --kubeconfig "$KUBECONFIG" config current-context | tr -d '\r')" = "$CONTEXT" ] \
    || die "kubectl context mismatch"
}

# keep_kubeconfig: move the guard's kubeconfig to KEPT_KUBECONFIG (mode 0600) and remove the
# guard's temporary folder.
keep_kubeconfig() {
  local from folder
  if [ "$TOOL_OS" = windows ]; then from="$(cygpath -u "$KUBECONFIG")"; else from="$KUBECONFIG"; fi
  folder="$(dirname "$from")"
  case "$(basename "$folder")" in
    br-kubeconfig-"$CLUSTER"-*) ;;
    *) die "not the guard's kubeconfig folder: $folder" ;;
  esac
  mkdir -p "$(dirname "$KEPT_KUBECONFIG")"
  install -m 0600 "$from" "$KEPT_KUBECONFIG"
  rm -rf "$folder"
  KUBECONFIG="$(native "$KEPT_KUBECONFIG")"
  export KUBECONFIG
}

k() { "$KUBECTL" --context "$CONTEXT" --kubeconfig "$KUBECONFIG" "$@"; }

cluster_exists() {
  "$KIND" get clusters | tr -d '\r' | grep -qx "$CLUSTER"
}

scratch() { mktemp -d "${TMPDIR:-/tmp}/br-kind-XXXXXX"; }

# The addresses of the nodes (IPv6 and Calico's tunnel included) where the API server answers on
# <port>. Its endpoint is one of them; a pod can reach it by any.
apiserver_addresses() {  # apiserver_addresses <port>: one address a line
  local port=$1 node nodes all address host code try
  nodes="$("$KIND" get nodes --name "$CLUSTER" | tr -d '\r')" || return 1
  for node in $nodes; do
    all="$(docker exec "$node" ip -o addr show scope global)" || return 1
    for address in $(printf '%s\n' "$all" | tr -d '\r' | awk '{sub("/.*", "", $4); print $4}'); do
      host="$address"
      [[ "$host" != *:* ]] || host="[$host]"
      for try in 1 2 3; do
        code=0
        docker exec "$node" curl -sk --max-time 5 "https://$host:$port/livez" >/dev/null || code=$?
        [ "$code" = 28 ] || break  # 28: no answer within its time, which is not a no
      done
      case "$code" in
        0) echo "$address" ;;
        7) ;;  # refused: it does not listen there
        28)
          echo "$node: no answer at $host:$port, asked 3 times: cannot say if the API server is there" >&2
          return 1
          ;;
        *) echo "$node: curl to $host:$port ended with $code" >&2; return 1 ;;
      esac
    done
  done
}

# An image built here and loaded into the node. kind imports it with ctr, which names its digest
# ref import-<date>@..., so the CRI could not resolve <name>@<digest>: the digest ref is made from
# the tag kind loaded (never --force), and the CRI must give it the same image ID as the tag (the
# spike's load_agent.sh does the same).
image_id() {  # image_id <node> <ref>: the CRI image ID
  docker exec "$1" crictl inspecti -o json "$2" \
    | "$PYTHON" -I -c 'import json,sys; print(json.load(sys.stdin)["status"]["id"])' | tr -d '\r'
}
load_by_digest() {  # load_by_digest <name> <tag>: load the tag, name it by digest, print the digest
  local name=$1 tag=$2 found="" node target
  "$KIND" load docker-image "$tag" --name "$CLUSTER" >/dev/null
  for node in $("$KIND" get nodes --name "$CLUSTER" | tr -d '\r'); do
    target="$(docker exec "$node" ctr -n k8s.io images ls 2>/dev/null \
      | awk -v t="$tag" '$1 == t {print $3}')"
    [[ "$target" =~ ^sha256:[0-9a-f]{64}$ ]] || die "$tag is not on $node"
    [ -z "$found" ] || [ "$found" = "$target" ] || die "the nodes hold different $tag"
    found="$target"
    if ! docker exec "$node" ctr -n k8s.io images ls -q | grep -qx "$name@$found"; then
      docker exec "$node" ctr -n k8s.io images tag "$tag" "$name@$found" >/dev/null
    fi
    [ "$(image_id "$node" "$name@$found")" = "$(image_id "$node" "$tag")" ] \
      || die "on $node the CRI does not resolve $name@$found to $tag"
  done
  echo "$found"
}
