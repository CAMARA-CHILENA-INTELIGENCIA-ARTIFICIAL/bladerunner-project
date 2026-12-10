#!/usr/bin/env bash
# Build the benign test agent reproducibly, load it into every br-spike node
# and check that containerd sees the build's manifest digest. Plan A:
# `kind load docker-image`; plan B: `kind load image-archive` of an OCI
# archive. Prints the digest reference to use (name@sha256:...) and records
# which plan worked in results/agent-image.txt.
source "$(dirname "$0")/lib.sh"
use_cluster
mkdir -p "$RESULTS"

NAME="docker.io/bladerunner/test-agent"
TAG="$NAME:spike"
CTX="$REPO_DIR/deploy/images/test-agent"
OUT="$(mktemp -d "${TMPDIR:-/tmp}/br-agent-XXXXXX")"
export SOURCE_DATE_EPOCH=0

docker buildx build --quiet --provenance=false --sbom=false \
  --output "type=oci,dest=$OUT/agent.tar,name=$TAG,rewrite-timestamp=true" "$CTX" >/dev/null
mkdir -p "$OUT/oci" && tar -xf "$OUT/agent.tar" -C "$OUT/oci" index.json
DIGEST="$("$PY" -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["manifests"][0]["digest"])' "$OUT/oci/index.json")"
[[ "$DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]] || die "no manifest digest in the OCI archive"
docker load -i "$OUT/agent.tar" >/dev/null

node_digests() {  # node, image name, target manifest digest as containerd stores it
  local node
  for node in $("$KIND" get nodes --name "$CLUSTER"); do
    docker exec "$node" ctr -n k8s.io images ls 2>/dev/null       | awk -v n="$NAME" -v node="$node" 'index($1, n) == 1 {print node, $1, $3}'
  done
}
nodes_have_digest() {
  local want=$1 count
  count="$(node_digests | awk -v d="$want" '$3 == d {print $1}' | sort -u | wc -l)"
  [ "$count" -eq "$("$KIND" get nodes --name "$CLUSTER" | wc -l)" ]
}

PLAN=""
"$KIND" load docker-image "$TAG" --name "$CLUSTER" >/dev/null
if nodes_have_digest "$DIGEST"; then
  PLAN="A (kind load docker-image)"
else
  "$KIND" load image-archive "$OUT/agent.tar" --name "$CLUSTER" >/dev/null
  nodes_have_digest "$DIGEST" && PLAN="B (kind load image-archive)"
fi
[ -n "$PLAN" ] || { node_digests >&2; die "no plan preserved digest $DIGEST"; }

# kind imports with `ctr import`, which names the digest refs import-<date>@...,
# so the CRI cannot resolve "$NAME@$DIGEST" (ErrImageNeverPull). On each node:
# 1. the mutable "$TAG" itself must point at the build's manifest digest;
# 2. only then is the digest ref created from it (never --force: an existing
#    ref is kept and checked instead);
# 3. the CRI image ID of the digest ref must be the build's config digest,
#    the same ID "$TAG" has.
CONFIG="$("$PY" -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["config"]["digest"])' \
  <(tar -xOf "$OUT/agent.tar" "blobs/sha256/${DIGEST#sha256:}"))"
[[ "$CONFIG" =~ ^sha256:[0-9a-f]{64}$ ]] || die "no config digest in the build manifest"

require_tag_target() {  # require_tag_target <node>: "$TAG" resolves to "$DIGEST"
  local target
  target="$(docker exec "$1" ctr -n k8s.io images ls 2>/dev/null | awk -v t="$TAG" '$1 == t {print $3}')"
  [ "$target" = "$DIGEST" ] || die "$TAG on $1 points at '${target:-nothing}', build is $DIGEST"
}
image_id() {  # image_id <node> <ref>: the CRI image ID (config digest)
  docker exec "$1" crictl inspecti -o json "$2" \
    | "$PY" -I -c 'import json,sys; print(json.load(sys.stdin)["status"]["id"])'
}
require_image_id() {  # require_image_id <node>
  local by_digest by_tag
  by_digest="$(image_id "$1" "$NAME@$DIGEST")" || die "CRI on $1 does not resolve $NAME@$DIGEST"
  by_tag="$(image_id "$1" "$TAG")"
  [ "$by_digest" = "$CONFIG" ] && [ "$by_tag" = "$CONFIG" ] \
    || die "image ID on $1: digest ref $by_digest, tag $by_tag, build config $CONFIG"
}

for node in $("$KIND" get nodes --name "$CLUSTER"); do
  require_tag_target "$node"
  if ! docker exec "$node" ctr -n k8s.io images ls -q | grep -qx "$NAME@$DIGEST"; then
    docker exec "$node" ctr -n k8s.io images tag "$TAG" "$NAME@$DIGEST" >/dev/null
  fi
  require_image_id "$node"
done

{
  echo "build manifest digest: $DIGEST"
  echo "build config digest (CRI image ID): $CONFIG"
  echo "per node: $TAG target == manifest digest, and image ID of $NAME@$DIGEST == $TAG == config digest: checked"
  echo "plan: $PLAN, plus a digest ref (ctr images tag) for the verified target"
  echo "containerd (ctr -n k8s.io images ls) on each node: node, ref, target digest"
  node_digests
  for node in $("$KIND" get nodes --name "$CLUSTER"); do
    echo "crictl images --digests on $node:"
    docker exec "$node" crictl images --digests | awk -v n="$NAME" 'NR == 1 || index($1, n) == 1'
    echo "crictl inspecti repoDigests on $node:"
    docker exec "$node" crictl inspecti "$NAME@$DIGEST" | grep -A4 '"repoDigests"'
  done
} | tee "$RESULTS/agent-image.txt" >&2
echo "$NAME@$DIGEST"
