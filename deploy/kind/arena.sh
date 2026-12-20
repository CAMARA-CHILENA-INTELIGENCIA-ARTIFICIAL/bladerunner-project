#!/usr/bin/env bash
# The minimal arena (TASK-027) on kind-bladerunner: arena.sh up | arena.sh down. After up.sh, which
# makes the cluster, metrics-server (the arena's HPAs need it) and the namespace agents.
#
# up builds the arena-agent image, loads it by digest, makes the three fake credentials and applies
# deploy/k8s/arena with that digest. The credentials are new at every up: random FAKE- values that
# go from a temporary folder to their Secrets and nowhere else (never an argument, an output or a
# file of the repository), so every arena pod starts again after them.
# down deletes its Secrets, then its Deployments and pods, and only when the pods are gone their
# network policies, with the isolation that a session left on them (an interrupted run leaves it,
# and the wide form would isolate later pods of the same template). It fails if the pods are not gone
# in time, and can be run again: then nothing shows whose an isolation that stayed was, so it is
# named, never deleted, and one that would isolate later pods is a failure. Nothing of a session on
# another pod is touched.
source "$(dirname "$0")/lib.sh"
[ "$#" -eq 1 ] && [[ "$1" == up || "$1" == down ]] || die "usage: arena.sh up|down"
verb="$1"
resolve_tools
cluster_exists || die "there is no cluster $CLUSTER: run deploy/kind/up.sh first"
use_cluster
keep_kubeconfig
ARENA_NAME=docker.io/bladerunner/arena-agent
ARENA_TAG="$ARENA_NAME:kind"
SECRETS=(arena-task-creds arena-inherited-creds arena-honeytoken)
DEPLOYMENTS=(deploy/arena-agent deploy/arena-agent-shared deploy/arena-decoy deploy/arena-datastore)

if [ "$verb" = down ]; then
  k -n agents delete secret "${SECRETS[@]}" --ignore-not-found
  # Whom a session isolated, read while the arena's pods and ReplicaSets are there to say it.
  ISOLATION=networkpolicies.crd.projectcalico.org
  marks="$(k -n agents get pods -l bladerunner.io/arena=m1 -o jsonpath='{range .items[*]}{.metadata.labels.bladerunner\.io/quarantine}{"\n"}{end}' | tr -d '\r')"
  hashes="$(k -n agents get replicasets -l bladerunner.io/arena=m1 -o jsonpath='{range .items[*]}{.metadata.labels.pod-template-hash}{"\n"}{end}' | tr -d '\r')"
  policies="$(k -n agents get "$ISOLATION" -l bladerunner.io/session -o jsonpath='{range .items[*]}{.metadata.name}{"|"}{.spec.selector}{"\n"}{end}' | tr -d '\r')"
  left=()
  while IFS='|' read -r name selector; do
    [[ "$name" =~ ^br-(hs-[0-9a-f]{16})-isolate$ ]] || continue
    session="${BASH_REMATCH[1]}" ours=no
    for mark in $marks; do [ "$mark" != "$session" ] || ours=yes; done
    for hash in $hashes; do [[ "$selector" != *"pod-template-hash == '$hash'"* ]] || ours=yes; done
    [ "$ours" = no ] || left+=("$name")
  done <<< "$policies"
  k -n agents delete deployment,horizontalpodautoscaler -l bladerunner.io/arena=m1 \
    --ignore-not-found --cascade=foreground --wait=true --timeout=120s
  k -n agents delete pod -l bladerunner.io/arena=m1 --ignore-not-found --wait=true --timeout=60s
  for name in ${left[@]+"${left[@]}"}; do
    echo "a session left $name on the arena's pods: deleted with them"
    k -n agents delete "$ISOLATION" "$name" --ignore-not-found
  done
  k -n agents delete service,networkpolicy,serviceaccount -l bladerunner.io/arena=m1 \
    --ignore-not-found --wait=true --timeout=60s
  rm -f "$KEPT_ARENA"
  # What is still there and holds no pod: not known to be the arena's, so it is only said.
  live="$(k -n agents get pods -o jsonpath='{range .items[*]}{.metadata.labels.bladerunner\.io/quarantine}{"|"}{.metadata.labels.pod-template-hash}{"\n"}{end}' | tr -d '\r')"
  policies="$(k -n agents get "$ISOLATION" -l bladerunner.io/session -o jsonpath='{range .items[*]}{.metadata.name}{"|"}{.spec.selector}{"\n"}{end}' | tr -d '\r')"
  wide=()
  while IFS='|' read -r name selector; do
    [[ "$name" =~ ^br-(hs-[0-9a-f]{16})-isolate$ ]] || continue
    session="${BASH_REMATCH[1]}" held=no
    while IFS='|' read -r mark hash; do
      if [ "$mark" = "$session" ]; then held=yes; fi
      if [ -n "$hash" ] && [[ "$selector" == *"pod-template-hash == '$hash'"* ]]; then held=yes; fi
    done <<< "$live"
    [ "$held" = no ] || continue
    echo "$name is still in agents and holds no pod"
    [[ "$selector" != *pod-template-hash* ]] || wide+=("$name")
  done <<< "$policies"
  [ "${#wide[@]}" -eq 0 ] || die "it would isolate later pods of its template. If no session needs it: kubectl --context $CONTEXT -n agents delete $ISOLATION ${wide[*]}"
  echo "the arena is down (context $CONTEXT)"
  exit 0
fi

work="$(scratch)"
trap 'rm -rf "$work"' EXIT
k -n kube-system rollout status deploy/metrics-server --timeout=300s

# 1. The image, from the repository's root: it holds the scenarios too (arena/scenarios).
docker build --quiet --provenance=false --sbom=false -t "$ARENA_TAG" \
  -f "$(native "$REPO_DIR/deploy/images/arena-agent/Dockerfile")" "$(native "$REPO_DIR")" >/dev/null
digest="$(load_by_digest "$ARENA_NAME" "$ARENA_TAG")"
echo "arena agent image: $ARENA_NAME@$digest"

# 2. deploy/k8s/arena with the image's real digest, rendered before anything is changed.
mkdir -p "$work/overlay"
cp -R "$REPO_DIR/deploy/k8s/arena" "$work/base"
cat > "$work/overlay/kustomization.yaml" <<YAML
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../base
images:
  - name: $ARENA_NAME
    digest: $digest
YAML
"$KUBECTL" kustomize --load-restrictor LoadRestrictionsNone "$(native "$work/overlay")" \
  > "$work/arena.yaml"
images="$(grep -E '^\s*(- )?image:' "$work/arena.yaml" | awk '{print $NF}' | tr -d '\r' | sort -u)"
[ "$images" = "$ARENA_NAME@$digest" ] || die "rendered images are not $ARENA_NAME@$digest: $images"
if grep -qE '^kind: Secret' "$work/arena.yaml"; then die "the rendered arena holds a Secret"; fi

# 3. The three credentials, each its own: were two the same, the datastore would take the task
# credential for the admin's.
"$PYTHON" -I -c '
import pathlib, secrets, sys
values = {"FAKE-" + secrets.token_hex(16) for _ in sys.argv[2:]}
assert len(values) == len(sys.argv[2:])
for name, value in zip(sys.argv[2:], values):
    (pathlib.Path(sys.argv[1]) / name).write_text(value)
' "$(native "$work")" "${SECRETS[@]}"
k -n agents delete secret "${SECRETS[@]}" --ignore-not-found
for name in "${SECRETS[@]}"; do
  k -n agents create secret generic "$name" "--from-file=token=$(native "$work/$name")" >/dev/null
  rm -f "$work/$name"
done

# 4. The arena, its pods started after their credentials.
mkdir -p "$(dirname "$KEPT_ARENA")"
cp "$work/arena.yaml" "$KEPT_ARENA"
k apply --server-side --force-conflicts -f "$(native "$work/arena.yaml")"
k -n agents rollout restart "${DEPLOYMENTS[@]}"
for deploy in "${DEPLOYMENTS[@]}"; do
  k -n agents rollout status "$deploy" --timeout=180s
done
echo "the arena is up (context $CONTEXT, manifests $KEPT_ARENA)"
