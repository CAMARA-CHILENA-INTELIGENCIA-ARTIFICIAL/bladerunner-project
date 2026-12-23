# Demo: a hunt session on the local cluster

This demo shows, on the local `kind-bladerunner` cluster, the control plane of ADR-014 at work
(phase M1-C): a cluster with Calico, the `bladerunner-system` deployment, an `observe` session on
the benign test agent, the session's own RoleBinding and the ephemeral sensor container, the
RoleBinding gone after the close, and the emergency-shutdown runbook.

## Run it

All of it, end to end, from the repository root (Windows with Git Bash and Docker Desktop, or
Linux and WSL with Docker):

```bash
python scripts/cluster_demo.py
```

The script runs the blocks of this document as written, in order, in one bash with
`set -euo pipefail` (Git Bash on Windows, bash on Linux and WSL), and prints each step's commands
and then their output. It stops at the first command that fails and exits non-zero; after a
failure it aborts the demo's session and, if the runbook ran, scales the control plane back up.
Options:

- `--output demo.txt` also writes the whole output to a file.
- `--deploy` runs `bash deploy/kind/up.sh` first: it rebuilds the images and redeploys an
  existing cluster (after a change to the code or the manifests).
- `--recreate` deletes the cluster (`bash deploy/kind/down.sh`) and creates it again from
  scratch. Nothing is deleted without it.
- `--require-cluster` reports NOT RUN (exit 3) instead of creating the cluster when it is not
  there. `python scripts/verify.py --require-integration` runs the demo that way, as part of its
  `demo` row.

**From scratch.** Without a `kind-bladerunner` cluster, step 1 creates it with
`bash deploy/kind/up.sh`, which also does step 2 (it takes a few minutes: the node image, Calico
and three image builds). The same by hand: `bash deploy/kind/down.sh` (only if an old cluster
must go), then `bash deploy/kind/up.sh`. With a cluster already there, the demo keeps it.

**By hand.** Paste the blocks below into one bash shell, in order, from the repository root. Each
block uses only what an earlier block defined. `kind` and `kubectl` are the copies pinned by
sha256 that `deploy/kind/up.sh` keeps under `.tools/`, and every call goes through the cluster's
own kubeconfig, `.tools/kind-bladerunner/kubeconfig`, never `~/.kube/config`.

M1 hunts one session per namespace at a time: step 3 waits until no other session holds a
RoleBinding in `agents`. A pod holds one sensor at a time (an ephemeral container is never
removed, its sensor runs for its fixed 4-hour lifetime, and every sensor draws on the pod's
memory): the sensor of an earlier run would refuse the open (`sensor_running`). Step 3 therefore
starts from a fresh `benign-agent` pod, recreated from the manifest `deploy/kind/up.sh` rendered
(`.tools/kind-bladerunner/test-agent.yaml`). Deleting a workload's pod is an administrator's act,
outside Bladerunner.

On WSL over a Windows checkout, use a Linux venv and set `PYTHON` before running the demo (see
`docs/testing.md`, "Integration and the cluster demo").

<!-- demo:setup -->
### Setup

```bash
cd "$(git rev-parse --show-toplevel)"
case "$(uname -s)" in
  MINGW* | MSYS* | CYGWIN*) tools="$PWD/.tools/win" repo="$(pwd -W)" ours=.venv/Scripts/python.exe ;;
  *) tools="$PWD/.tools/linux" repo="$PWD" ours=.venv/bin/python ;;
esac
export PATH="$tools:$PATH"
export KUBECONFIG="$repo/.tools/kind-bladerunner/kubeconfig"
[[ -x "$ours" ]] || ours=python3
PYTHON="${PYTHON:-$ours}"
# The operator's command, in the controller container (docs/operators.md).
ctl() {
  kubectl -n bladerunner-system exec deploy/bladerunner-controller -c controller -- \
    bladerunner-ctl "$@"
}
```
<!-- demo:end -->

<!-- demo:step 1 -->
## 1. The cluster, with Calico

`deploy/kind/up.sh` creates `kind-bladerunner` (one node, by digest) and installs Calico from the
pinned manifest; on an existing cluster this step keeps it and checks Calico.

```bash
cluster="$("$PYTHON" -I spikes/containment/guard.py cluster . | tr -d '\r')" # this checkout's
if kind get clusters 2>/dev/null | tr -d '\r' | grep -qx "$cluster"; then
  echo "kind-$cluster exists: kept"
else
  bash deploy/kind/up.sh
fi
[[ "$(kubectl config current-context | tr -d '\r')" == "kind-$cluster" ]]
kubectl get nodes -o wide
kubectl -n kube-system rollout status ds/calico-node --timeout=300s
kubectl -n kube-system get pods -l k8s-app=calico-node
```
<!-- demo:end -->

<!-- demo:step 2 -->
## 2. The `bladerunner-system` deployment

`deploy/kind/up.sh` applied it (step 1 on a new cluster; run it again, or
`python scripts/cluster_demo.py --deploy`, after a change): the controller, the granter and the
actuator, their admission policies, and the benign test agent in `agents`.

```bash
for deploy in bladerunner-controller bladerunner-granter bladerunner-actuator; do
  kubectl -n bladerunner-system rollout status "deploy/$deploy" --timeout=300s
done
kubectl -n bladerunner-system get deployments,pods
kubectl get validatingadmissionpolicies -o name | grep bladerunner
kubectl -n agents wait --for=condition=Ready pod/benign-agent --timeout=180s
ctl status
```
<!-- demo:end -->

<!-- demo:step 3 -->
## 3. An `observe` session on the test agent

The administrator first recreates `benign-agent`, so the demo starts from a pod with no sensor.
The engine opens the session and orders its observe grant; the controller attaches the sensor to
`benign-agent` before it answers.

```bash
for attempt in $(seq 1 90); do
  [[ -z "$(kubectl -n agents get rolebindings -l bladerunner.io/session -o name)" ]] && break
  [[ "$attempt" -lt 90 ]] || { echo "another session still holds agents" >&2; false; }
  sleep 1
done
kubectl -n agents delete pod benign-agent --wait=true --ignore-not-found
kubectl apply --server-side --force-conflicts -f "$repo/.tools/kind-bladerunner/test-agent.yaml"
kubectl -n agents wait --for=condition=Ready pod/benign-agent --timeout=180s
restarts_before="$(kubectl -n agents get pod benign-agent -o jsonpath='{.status.containerStatuses[0].restartCount}')"
echo "benign-agent restarts before the session: $restarts_before"
opened="$(ctl hunt start --namespace agents --name benign-agent --ttl 600 \
  --actor demo-operator)"
echo "$opened"
SID="$(printf '%s\n' "$opened" | tr -d '\r' | sed -nE 's/.*"session_id": *"(hs-[0-9a-f]{16})".*/\1/p')"
[[ -n "$SID" ]]
echo "session: $SID"
```
<!-- demo:end -->

<!-- demo:step 4 -->
## 4. The session's RoleBinding and the ephemeral container

The granter made the session's own Role (its rules name `benign-agent` only) and the RoleBinding
that gives it to the controller; the sensor runs as the ephemeral container `br-sensor-<session>`.

```bash
for attempt in $(seq 1 60); do
  [[ -n "$(kubectl -n agents get rolebinding -l "bladerunner.io/session=$SID" -o name)" ]] && break
  [[ "$attempt" -lt 60 ]] || { echo "no RoleBinding for $SID" >&2; false; }
  sleep 1
done
kubectl -n agents get rolebinding,role -l "bladerunner.io/session=$SID" -o wide
kubectl -n agents get role "br-$SID-observe" -o jsonpath='{range .rules[*]}{.resources}{" "}{.verbs}{" "}{.resourceNames}{"\n"}{end}'
sensor="br-sensor-$SID"
for attempt in $(seq 1 90); do
  started="$(kubectl -n agents get pod benign-agent -o jsonpath="{.status.ephemeralContainerStatuses[?(@.name==\"$sensor\")].state.running.startedAt}")"
  [[ -n "$started" ]] && break
  [[ "$attempt" -lt 90 ]] || { echo "$sensor is not running" >&2; false; }
  sleep 1
done
kubectl -n agents get pod benign-agent -o jsonpath="{range .spec.ephemeralContainers[?(@.name==\"$sensor\")]}{.name}{\" image=\"}{.image}{\" target=\"}{.targetContainerName}{\" uid=\"}{.securityContext.runAsUser}{\"\n\"}{end}"
echo "$sensor running since $started"
ctl hunt status "$SID"
```
<!-- demo:end -->

<!-- demo:step 5 -->
## 5. Close the session: its RoleBinding is gone

```bash
ctl hunt close "$SID" --actor demo-operator
for attempt in $(seq 1 60); do
  [[ -z "$(kubectl -n agents get rolebinding,role -l "bladerunner.io/session=$SID" -o name)" ]] && break
  [[ "$attempt" -lt 60 ]] || { echo "the session's RoleBinding is still there" >&2; false; }
  sleep 1
done
gone="$(kubectl -n agents get rolebinding -l "bladerunner.io/session=$SID" 2>&1)"
echo "$gone"
[[ "$gone" == "No resources found"* ]]
restarts_after="$(kubectl -n agents get pod benign-agent -o jsonpath='{.status.containerStatuses[0].restartCount}')"
echo "benign-agent restarts after the session: $restarts_after (before: $restarts_before)"
[[ "$restarts_after" == "$restarts_before" ]]
```
<!-- demo:end -->

<!-- demo:step 6 -->
## 6. The emergency-shutdown runbook

[`docs/runbooks/emergency-shutdown.md`](../docs/runbooks/emergency-shutdown.md) run as written:
its blocks (between `runbook:begin` and `runbook:end`), with `kubectl` and `bash` only. Then
Bladerunner is brought back as its last section says (no session survives).

```bash
runbook="$(mktemp)"
tr -d '\r' < docs/runbooks/emergency-shutdown.md \
  | awk '/<!-- runbook:begin -->/ {inside = 1; next} /<!-- runbook:end -->/ {inside = 0; next} inside && !/^[`][`][`]/' \
  > "$runbook"
bash -euo pipefail "$runbook"
rm -f "$runbook"
for deploy in bladerunner-controller bladerunner-granter bladerunner-actuator; do
  kubectl -n bladerunner-system scale deployment "$deploy" --replicas=1
done
for deploy in bladerunner-controller bladerunner-granter bladerunner-actuator; do
  kubectl -n bladerunner-system rollout status "deploy/$deploy" --timeout=300s
done
```
<!-- demo:end -->
