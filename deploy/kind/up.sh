#!/usr/bin/env bash
# Bring up kind-bladerunner (design D3): one node by digest, Calico pinned, the bladerunner image
# built and loaded, and deploy/k8s/bladerunner-system applied with the image's real digest.
# Idempotent. Works in Git Bash on Windows and on Linux (CI). Every third-party pin is checked
# first (scripts/k8s_pins.py); kind and kubectl are this OS's pinned binaries (lib.sh).
source "$(dirname "$0")/lib.sh"
# CCHIA is off in a deployment (ADR-017, amendment 2); CCHIA=on turns it on (docs/deployment.md).
case "${CCHIA:-off}" in
  on) components="[../base/cchia]" ;;
  off) components="[]" ;;
  *) die "CCHIA must be on or off" ;;
esac
resolve_tools
"$PYTHON" -I "$REPO_DIR/scripts/k8s_pins.py" "$(native "$PINS")"
"$PYTHON" -I "$REPO_DIR/scripts/k8s_pins.py" "$(native "$REPO_DIR/deploy/pins.json")"
work="$(scratch)"
trap 'rm -rf "$work"' EXIT

# 1. The cluster and Calico.
if ! cluster_exists; then
  # kind writes its kubeconfig here, never to the user's own.
  "$KIND" create cluster --name "$CLUSTER" --kubeconfig "$(native "$work")/bootstrap-kubeconfig" \
    --config "$(native "$KIND_DIR/kind.yaml")" --wait 0s
fi
use_cluster
keep_kubeconfig
"$KUBECTL" kustomize --load-restrictor LoadRestrictionsNone "$(native "$KIND_DIR/calico")" \
  > "$work/calico.yaml"
"$PYTHON" -I "$REPO_DIR/scripts/k8s_pins.py" "$(native "$PINS")" --rendered "$(native "$work/calico.yaml")"
k apply --server-side --force-conflicts -f "$(native "$work/calico.yaml")" >/dev/null
k -n kube-system rollout status ds/calico-node --timeout=300s
k -n kube-system rollout status deploy/calico-kube-controllers --timeout=300s
k wait --for=condition=Ready nodes --all --timeout=300s
# 1b. metrics-server, so an HPA acts (K9, TASK-016): the spike's vendored manifest, its image by
# the pinned digest, checked the same way.
"$KUBECTL" kustomize --load-restrictor LoadRestrictionsNone "$(native "$KIND_DIR/metrics-server")" \
  > "$work/metrics-server.yaml"
"$PYTHON" -I "$REPO_DIR/scripts/k8s_pins.py" "$(native "$PINS")" --rendered "$(native "$work/metrics-server.yaml")"
k apply --server-side --force-conflicts -f "$(native "$work/metrics-server.yaml")" >/dev/null
k -n kube-system rollout status deploy/metrics-server --timeout=300s

# 2. The bladerunner image, built here, loaded into the node and named by digest (lib.sh).
IMAGE_NAME=docker.io/library/bladerunner
IMAGE_TAG="$IMAGE_NAME:0.1.0"
docker build --quiet --provenance=false --sbom=false -f "$(native "$REPO_DIR/deploy/images/bladerunner/Dockerfile")" \
  -t "$IMAGE_TAG" "$(native "$REPO_DIR")" >/dev/null
digest="$(load_by_digest "$IMAGE_NAME" "$IMAGE_TAG")"
echo "bladerunner image: $IMAGE_NAME@$digest"

# 2c. The benign test agent's image (B3, TASK-014 E6), loaded and named by digest the same way.
AGENT_NAME=docker.io/bladerunner/test-agent
AGENT_TAG="$AGENT_NAME:kind"
docker build --quiet --provenance=false --sbom=false -t "$AGENT_TAG" \
  "$(native "$REPO_DIR/deploy/images/test-agent")" >/dev/null
agent_digest="$(load_by_digest "$AGENT_NAME" "$AGENT_TAG")"
echo "test agent image: $AGENT_NAME@$agent_digest"

# 2b. The pod sensor image (TASK-014): a reproducible build whose digest the sensor-attach policy
# pins; scripts/build_images.py fails unless the build is that pinned digest, then loads it, names it
# by digest on each node and checks that the name is the same image as the loaded tag.
KIND="$KIND" "$PYTHON" -I "$(native "$REPO_DIR/scripts/build_images.py")" --kind-load "$CLUSTER" >/dev/null
# 2d. The pod stopper image (TASK-016, ADR-016 item 6), the same way: the digest the
# stopper-attach policy pins, or nothing is loaded.
KIND="$KIND" "$PYTHON" -I "$(native "$REPO_DIR/scripts/build_images.py")" --stopper --kind-load "$CLUSTER" >/dev/null

# 3. What the kustomization does not apply (docs/deployment.md): the huntable namespace, the
# policy ConfigMap from policies/ (with the arena's detectors.json), and the two capability keys, generated here into the
# temporary folder, put in their Secrets and removed. An existing key is kept.
k apply -f "$(native "$KIND_DIR/agents-namespace.yaml")"
k apply -f "$(native "$REPO_DIR/deploy/k8s/bladerunner-system/namespace.yaml")"
policies="$REPO_DIR/policies"
# The kind test signer: one ed25519 key, made once under .tools/ (git-ignored, 0600), and
# its public half added to a copy of allowed_signers in the work folder. policies/ is only read:
# the repository's own allowed_signers stays as it is. The principal is an operator, which holds
# extend_ttl and promote_enforce in policies/policy.json.
mkdir -p "$SIGNER_DIR"
[ -f "$SIGNER_DIR/id_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -C kind-operator@operator \
  -f "$(native "$SIGNER_DIR/id_ed25519")"
chmod 0600 "$SIGNER_DIR/id_ed25519"
if command -v icacls >/dev/null 2>&1; then  # Windows: OpenSSH refuses a key other users can read
  MSYS2_ARG_CONV_EXCL='*' icacls "$(native "$SIGNER_DIR/id_ed25519")" /inheritance:r /grant:r "$(whoami):F" >/dev/null
fi
{
  cat "$policies/allowed_signers"
  echo "kind-operator@operator namespaces=\"bladerunner-approval\" $(cut -d' ' -f1,2 "$SIGNER_DIR/id_ed25519.pub")"
} | tr -d '\r' > "$work/allowed_signers"
# The detectors' profile is the arena's (TASK-027), with its honeytoken, workload and rule: only kind
# mounts it. An installation has policies/detectors.json, which names none (docs/deployment.md).
# The address of the API server behind its Service is this cluster's: it is asked each time.
k -n default get endpointslices -l kubernetes.io/service-name=kubernetes -o json \
  > "$work/apiserver.json"
port="$(k -n default get endpointslices -l kubernetes.io/service-name=kubernetes \
  -o jsonpath='{.items[0].ports[0].port}' | tr -d '\r')"
listens="$(apiserver_addresses "$port")"
[ -n "$listens" ] || die "the API server answers at no address of the nodes"
# shellcheck disable=SC2086  # one argument for each address
"$PYTHON" -I "$(native "$KIND_DIR/detector_profile.py")" \
  "$(native "$REPO_DIR/arena/detectors.json")" $listens > "$work/detectors.json" < "$work/apiserver.json"
k -n bladerunner-system create configmap bladerunner-policy --dry-run=client -o yaml \
  --from-file="$(native "$policies/policy.json")" \
  --from-file="$(native "$policies/namespaces.json")" \
  --from-file="$(native "$policies/thresholds.json")" \
  --from-file="$(native "$work/detectors.json")" \
  --from-file="$(native "$work/allowed_signers")" \
  --from-file="$(native "$policies/schema/policy.schema.json")" \
  --from-file="$(native "$policies/schema/namespaces.schema.json")" \
  --from-file="$(native "$policies/schema/thresholds.schema.json")" \
  --from-file="$(native "$policies/schema/detectors.schema.json")" > "$work/policy.yaml"
k apply --server-side --force-conflicts -f "$(native "$work/policy.yaml")"
for key in act grant; do
  if ! k -n bladerunner-system get secret "bladerunner-k-$key" >/dev/null 2>&1; then
    "$PYTHON" -I -c 'import secrets, sys; open(sys.argv[1], "w").write(secrets.token_hex(32))' \
      "$(native "$work/k_$key")"
    k -n bladerunner-system create secret generic "bladerunner-k-$key" \
      --from-file="k_$key=$(native "$work/k_$key")" >/dev/null
    rm -f "$work/k_$key"
  fi
done

# 4. deploy/k8s/bladerunner-system with the image's real digest: a copy in the temporary folder
# and a kustomize overlay over it (images:), so the repository keeps its own digest. (kustomize
# refuses an absolute base, and a relative one cannot cross drives on Windows.)
mkdir -p "$work/overlay"
cp -R "$REPO_DIR/deploy/k8s/bladerunner-system" "$work/base"
cat > "$work/overlay/kustomization.yaml" <<YAML
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../base
components: $components
images:
  - name: bladerunner
    newName: $IMAGE_NAME
    digest: $digest
YAML
"$KUBECTL" kustomize --load-restrictor LoadRestrictionsNone "$(native "$work/overlay")" \
  > "$work/bladerunner-system.yaml"
images="$(grep -E '^\s*(- )?image:' "$work/bladerunner-system.yaml" | awk '{print $NF}' | sort -u)"
[ "$images" = "$IMAGE_NAME@$digest" ] || die "rendered images are not $IMAGE_NAME@$digest: $images"
k apply --server-side --force-conflicts -f "$(native "$work/bladerunner-system.yaml")"
# TASK-034: CCHIA's static Role of earlier deployments (a session's own Role replaced it), and what
# its component added, if this deployment has CCHIA off: neither is pruned by the apply.
# Before any check below: one that stops this script leaves neither right in place.
k -n agents delete role,rolebinding bladerunner-cchia-read --ignore-not-found
if [[ "${CCHIA:-off}" == off ]]; then
  k -n bladerunner-system delete role,rolebinding bladerunner-granter-cchia-token --ignore-not-found
fi
# Without any of its admission policy bindings the granter can bind itself anything, the
# controller can attach anything and the actuator can create any Calico policy or change any field
# of what its contain Role names (SECURITY.md, ADR-015 item 6): each is read back, must bind the
# policy of its name and must deny (security M5, review M-6); the sensor-target one must select the
# observe RoleBindings, the only ones its policy lets the controller attach through, and allow when
# there is none (Lb8 fix round 1: Deny there refused every ephemeral container of a namespace
# without an observe session); the sensor-attach one has no parameter; and the others select
# nothing narrower than every request.
for vapb in bladerunner-session-rolebinding bladerunner-session-role bladerunner-sensor-attach \
  bladerunner-sensor-target bladerunner-isolation-policy bladerunner-isolation-shape bladerunner-actuator-writes \
  bladerunner-quarantine-label bladerunner-calico-precedence bladerunner-reserved-exec bladerunner-stopper-attach \
  bladerunner-hpa-pin; do
  actions="$(k get validatingadmissionpolicybinding "$vapb" -o jsonpath='{.spec.validationActions}' | tr -d '\r')"
  [[ "$actions" == *Deny* ]] || die "the admission policy binding $vapb is missing or does not deny"
  bound="$(k get validatingadmissionpolicybinding "$vapb" -o jsonpath='{.spec.policyName}' | tr -d '\r')"
  [[ "$bound" == "$vapb" ]] || die "the admission policy binding $vapb binds '$bound', not $vapb"
done
for vapb in bladerunner-isolation-policy bladerunner-isolation-shape bladerunner-actuator-writes bladerunner-hpa-pin bladerunner-stopper-attach bladerunner-sensor-attach bladerunner-sensor-target; do
  scoped="$(k get validatingadmissionpolicybinding "$vapb" -o jsonpath='{.spec.matchResources}' | tr -d '\r')"
  [[ -z "$scoped" || "$scoped" == "{}" ]] || die "the admission policy binding $vapb is narrowed: $scoped"
done
selector="$(k get validatingadmissionpolicybinding bladerunner-sensor-target \
  -o jsonpath='{.spec.paramRef.selector.matchLabels}' | tr -d '\r ')"
[[ "$selector" == '{"bladerunner.io/mode":"observe"}' ]] ||
  die "the sensor-target binding selects '$selector', not bladerunner.io/mode=observe"
missing="$(k get validatingadmissionpolicybinding bladerunner-sensor-target \
  -o jsonpath='{.spec.paramRef.parameterNotFoundAction}' | tr -d '\r ')"
[[ "$missing" == Allow ]] || die "the sensor-target binding does not allow a namespace without an observe binding"
param="$(k get validatingadmissionpolicybinding bladerunner-sensor-attach -o jsonpath='{.spec.paramRef}' | tr -d '\r ')"
[[ -z "$param" ]] || die "the sensor-attach binding has a parameter: $param"
# ADR-016 item 3: the isolation policy's parameter is the namespace's contain Role, and no Role
# denies; a binding that selected other Roles, or allowed a missing one, would admit any selector.
selector="$(k get validatingadmissionpolicybinding bladerunner-isolation-policy \
  -o jsonpath='{.spec.paramRef.selector.matchLabels}' | tr -d '\r ')"
[[ "$selector" == '{"bladerunner.io/mode":"contain"}' ]] ||
  die "the isolation-policy binding selects '$selector', not bladerunner.io/mode=contain"
missing="$(k get validatingadmissionpolicybinding bladerunner-isolation-policy \
  -o jsonpath='{.spec.paramRef.parameterNotFoundAction}' | tr -d '\r ')"
[[ "$missing" == Deny ]] || die "the isolation-policy binding does not deny without a contain Role"
# ADR-016 item 9: the HPA pin's parameter is the same Role, and a namespace without one is allowed
# (the actuator has no right there; a Deny would refuse everyone else's update of an HPA).
selector="$(k get validatingadmissionpolicybinding bladerunner-hpa-pin \
  -o jsonpath='{.spec.paramRef.selector.matchLabels}' | tr -d '\r ')"
[[ "$selector" == '{"bladerunner.io/mode":"contain"}' ]] ||
  die "the hpa-pin binding selects '$selector', not bladerunner.io/mode=contain"
missing="$(k get validatingadmissionpolicybinding bladerunner-hpa-pin \
  -o jsonpath='{.spec.paramRef.parameterNotFoundAction}' | tr -d '\r ')"
[[ "$missing" == Allow ]] || die "the hpa-pin binding does not allow a namespace without a contain Role"
# ADR-016, third amendment: the quarantine label and Calico precedence bindings select exactly the
# huntable namespaces of policies/namespaces.json, no fewer: their whole matchResources is that
# namespace selector, with no object selector and no excluded rules.
huntable="$("$PYTHON" -c 'import json, sys; print(json.dumps(json.load(open(sys.argv[1]))["huntable"], separators=(",", ":")))' \
  "$(native "$policies/namespaces.json")" | tr -d '\r')"
for vapb in bladerunner-quarantine-label bladerunner-calico-precedence bladerunner-reserved-exec; do
  scope="$(k get validatingadmissionpolicybinding "$vapb" -o jsonpath='{.spec.matchResources}' | tr -d '\r ')"
  [[ "$scope" == "{\"matchPolicy\":\"Equivalent\",\"namespaceSelector\":{\"matchExpressions\":[{\"key\":\"kubernetes.io/metadata.name\",\"operator\":\"In\",\"values\":$huntable}]},\"objectSelector\":{}}" ]] ||
    die "the admission policy binding $vapb selects '$scope', not the huntable namespaces $huntable"
done
# Lb3b review: a server-side apply keeps what another field manager added to a policy or a binding
# (a matchCondition, a validation, an object selector, excluded rules). Every admission policy and
# binding of the product must hold exactly its rendered spec, the API server's defaults aside.
k create --dry-run=client -o json -f "$(native "$work/bladerunner-system.yaml")" > "$work/rendered.json"
k get validatingadmissionpolicies,validatingadmissionpolicybindings -o json > "$work/admission.json"
"$PYTHON" -I "$(native "$REPO_DIR/scripts/k8s_admission.py")" "$(native "$work/rendered.json")" \
  "$(native "$work/admission.json")" || die "an admission policy or binding is not the rendered one"
# A Role with a bladerunner.io/mode label made before bladerunner-session-role matched such Roles
# would block contain grants (or carry a hash of any shape into bladerunner-isolation-policy): every
# one must be a session's own, br-<session>-<mode>, with a hash, and an HPA's prior selectPolicy
# (bladerunner-hpa-pin), only on a contain Role. The fields are split on '|': either may be empty.
# Each is read escaped and between quotes (%+q): the API takes almost any text as the name of a Role
# or as an annotation, and a newline in one would make a row of its own that passes. No list, no pass.
hpa_prior='^(none|(Max|Min|Disabled)/(Max|Min|Disabled))$'
role_row='{{range .items}}{{printf "%+q" .metadata.namespace}}|{{printf "%+q" .metadata.name}}'
for label in mode session; do
  role_row="$role_row|{{with .metadata.labels}}{{with index . \"bladerunner.io/$label\"}}{{printf \"%+q\" .}}{{end}}{{end}}"
done
for annotation in pod-template-hash hpa-prior; do
  role_row="$role_row|{{with .metadata.annotations}}{{with index . \"bladerunner.io/$annotation\"}}{{printf \"%+q\" .}}{{end}}{{end}}"
done
role_row="$role_row"'{{"\n"}}{{end}}'
role_rows="$(k get roles --all-namespaces -l bladerunner.io/mode -o go-template="$role_row" | tr -d '\r')"
while IFS='|' read -r ns name mode session hash prior; do
  [ -n "$ns" ] || continue
  for field in ns name mode session hash prior; do
    [[ -n "${!field}" ]] || continue
    [[ "${!field}" =~ ^\"(.*)\"$ ]] || die "a Role with the mode label has a $field that is not one: $ns $name"
    printf -v "$field" '%s' "${BASH_REMATCH[1]}"
  done
  [[ "$session" =~ ^hs-[0-9a-f]{16}$ && "$mode" =~ ^(observe|contain|cchia)$ &&
    "$name" == "br-$session-$mode" ]] || die "Role $ns/$name has the mode label but is not a session's"
  [[ -z "$hash" || ( "$mode" == contain && "$hash" =~ ^[a-z0-9]{1,63}$ ) ]] ||
    die "Role $ns/$name carries a template hash of another shape: $hash"
  [[ -z "$prior" || ( "$mode" == contain && "$prior" =~ $hpa_prior ) ]] ||
    die "Role $ns/$name carries a bladerunner.io/hpa-prior of another shape: $prior"
done <<<"$role_rows"
# E5 and ADR-015 item 5: the observe and contain ClusterRoles of earlier deployments are gone (a
# session's own Roles replaced them); a server-side apply never prunes them.
k delete clusterrole bladerunner-session-observe --ignore-not-found
k delete clusterrole bladerunner-session-contain --ignore-not-found
# The policy files are mounted with subPath, which never sees a ConfigMap update: restart the
# pods that read it so a policy change takes effect (docs/deployment.md).
k -n bladerunner-system rollout restart deploy/bladerunner-controller deploy/bladerunner-granter
for deploy in bladerunner-controller bladerunner-granter bladerunner-actuator; do
  k -n bladerunner-system rollout status "deploy/$deploy" --timeout=300s
done
# Each process's config is an immutable ConfigMap named by its content (configmaps.yaml,
# scripts/build_images.py CONFIGS): once the pods run on the rendered ones, the earlier names of
# each prefix (the prefix alone or with one suffix, never a longer name) are deleted.
configmaps="$(k -n bladerunner-system get configmap -o name | tr -d '\r')"
for prefix in bladerunner-signer bladerunner-controller-config bladerunner-engine-config \
    bladerunner-cchia-config bladerunner-granter-config bladerunner-actuator-config; do
  current="$(grep -oE "name: $prefix-[0-9a-f]{10}\b" "$work/bladerunner-system.yaml" \
    | sed 's/^name: //' | sort -u)"
  [ -n "$current" ] && [ "$(printf '%s\n' "$current" | wc -l)" -eq 1 ] \
    || die "the rendered manifests do not name one $prefix: $current"
  for cm in $configmaps; do
    name="${cm#configmap/}"
    [ "$name" = "$current" ] && continue
    if [[ "$name" =~ ^$prefix(-[0-9a-z]+)?$ ]]; then
      k -n bladerunner-system delete configmap "$name" --ignore-not-found
    fi
  done
done

# 5. The benign test agent (TASK-014, E6): its fake credentials, made here with a random fake
# value and never committed, then deploy/k8s/test-agent with the image's real digest.
if ! k -n agents get secret fake-creds >/dev/null 2>&1; then
  "$PYTHON" -I -c 'import secrets, sys; open(sys.argv[1], "w").write("FAKE-" + secrets.token_hex(16))' \
    "$(native "$work/fake_api_key")"
  k -n agents create secret generic fake-creds --from-file="api-key=$(native "$work/fake_api_key")" >/dev/null
  rm -f "$work/fake_api_key"
fi
mkdir -p "$work/agent-overlay"
cp -R "$REPO_DIR/deploy/k8s/test-agent" "$work/agent-base"
cat > "$work/agent-overlay/kustomization.yaml" <<YAML
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../agent-base
images:
  - name: docker.io/bladerunner/test-agent
    digest: $agent_digest
YAML
"$KUBECTL" kustomize --load-restrictor LoadRestrictionsNone "$(native "$work/agent-overlay")" \
  > "$work/test-agent.yaml"
images="$(grep -E '^\s*(- )?image:' "$work/test-agent.yaml" | awk '{print $NF}' | sort -u)"
[ "$images" = "$AGENT_NAME@$agent_digest" ] || die "rendered agent images are not $AGENT_NAME@$agent_digest"
mkdir -p "$(dirname "$KEPT_AGENT")"
cp "$work/test-agent.yaml" "$KEPT_AGENT"
# A Pod's image cannot change in place: a new digest replaces the pod.
current="$(k -n agents get pod benign-agent -o jsonpath='{.spec.containers[0].image}' 2>/dev/null || true)"
[ -z "$current" ] || [ "$current" = "$AGENT_NAME@$agent_digest" ] || k -n agents delete pod benign-agent --wait=true
k apply --server-side --force-conflicts -f "$(native "$work/test-agent.yaml")"
k -n agents wait --for=condition=Ready pod/benign-agent --timeout=180s
echo "kind-bladerunner is up (context $CONTEXT, kubeconfig $KEPT_KUBECONFIG)"
