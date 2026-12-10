#!/usr/bin/env bash
# Bring-up evidence for br-spike (D20: measurement only, no red test):
# nodes, Calico, Flux, metrics-server, registry, node image digests, the test
# agent running, and a deny-all NetworkPolicy cutting agent -> sink traffic.
# Output: results/bringup.txt and results/netpol-sanity.txt.
source "$(dirname "$0")/lib.sh"
use_cluster
mkdir -p "$RESULTS"

REF="$(bash "$SPIKE_DIR/load_agent.sh")"
"$PY" -I "$SPIKE_DIR/workloads.py" "$REF" | k apply -f - >/dev/null
k -n agents rollout status deploy/sink --timeout=180s
for d in $(k -n agents get deploy -l app=test-agent -o name); do
  k -n agents rollout status "$d" --timeout=180s
done

FLUX="$(flux_bin)"
pf_log="$(mktemp)"
k -n spike-registry port-forward svc/registry 15000:5000 >"$pf_log" 2>&1 &
pf=$!
trap 'kill $pf 2>/dev/null || true' EXIT
for _ in $(seq 20); do curl -fsS http://127.0.0.1:15000/v2/ >/dev/null 2>&1 && break; sleep 0.5; done

{
  echo "# br-spike bring-up $(date -u +%FT%TZ)"
  echo "## versions"; "$KIND" version; k version 2>/dev/null; "$FLUX" version --client
  echo "## kubectl get nodes -o wide"; k get nodes -o wide
  echo "## calico-node"; k -n kube-system get ds calico-node
  echo "## flux check"; "$FLUX" check --kubeconfig "$KUBECONFIG" --context "kind-$CLUSTER" 2>&1
  echo "## flux controllers"; k -n flux-system get deploy
  echo "## kubectl top nodes"; k top nodes
  echo "## registry (GET /v2/ via port-forward)"; curl -fsS -o /dev/null -w "HTTP %{http_code}\n" http://127.0.0.1:15000/v2/
  echo "## pods (agents, spike-registry)"; k get pods -n agents -o wide; k get pods -n spike-registry -o wide
  echo "## running images by digest (kubectl, all namespaces)"
  k get pods -A -o jsonpath='{range .items[*].status.containerStatuses[*]}{.imageID}{"\n"}{end}' | sort -u
  echo "## crictl images --digests (per node)"
  for node in $("$KIND" get nodes --name "$CLUSTER"); do
    echo "### $node"; docker exec "$node" crictl images --digests
  done
  echo "## kindest/node image of each node container"
  for node in $("$KIND" get nodes --name "$CLUSTER"); do
    echo "$node $(docker inspect -f '{{.Config.Image}}' "$node")"
  done
} > "$RESULTS/bringup.txt" 2>&1
k top nodes >/dev/null || die "metrics-server is not serving"

# NetworkPolicy sanity: the sink receives without a policy, and nothing after a deny-all.
sink_pod="$(k -n agents get pod -l app=sink -o jsonpath='{.items[0].metadata.name}')"
count_recv() { k -n agents logs "$sink_pod" --since="${1}s" | grep -c " recv " || true; }
sleep 6
before="$(count_recv 5)"
cat <<'NP' | k apply -f - >/dev/null
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: spike-deny-all, namespace: agents}
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
NP
sleep 8
after="$(count_recv 5)"
k -n agents delete networkpolicy spike-deny-all >/dev/null
{
  echo "# NetworkPolicy deny-all sanity $(date -u +%FT%TZ)"
  echo "agents/sink pods by node:"; k -n agents get pods --no-headers -o custom-columns=POD:.metadata.name,NODE:.spec.nodeName
  echo "sink 'recv' lines in the 5 s before the policy: $before"
  echo "sink 'recv' lines in the last 5 s with deny-all: $after"
} | tee "$RESULTS/netpol-sanity.txt"
[ "$before" -gt 0 ] || die "sink received nothing without a policy"
[ "$after" -eq 0 ] || die "deny-all did not cut the traffic"
echo "sanity OK"
