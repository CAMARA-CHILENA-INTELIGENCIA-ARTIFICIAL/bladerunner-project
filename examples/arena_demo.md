# Demo: an attack in the arena, contained and released

This demo shows, on the local `kind-bladerunner` cluster, a whole hunt against a scripted agent
(TASK-027): the agent uses a credential that nobody should use, the detectors say so and cite what
they saw, the engine proposes, a person promotes the session with a signature, the engine contains
the pod, a second signature releases it, and the evidence is checked outside the cluster. Then the
same agent does only its task and nothing is proposed.

Every credential of the arena is fake, made at random when it is mounted, and its agent reaches
nothing but two services of the arena.

## Run it

All of it, end to end, from the repository root (Windows with Git Bash and Docker Desktop, or Linux
and WSL with Docker), with the package installed in the Python that runs it:

```bash
python scripts/cluster_demo.py --doc examples/arena_demo.md
```

It takes the options of the [other demo](cluster_session_demo.md): `--deploy`, `--recreate`,
`--require-cluster` (NOT RUN, exit 3, without the cluster) and `--output demo.txt`. The engine's
image must be this checkout's: after a change, `--deploy`. It stops at the first command that fails
and exits non-zero; it then aborts its session, deletes the isolation and takes the arena down.

`python scripts/verify.py --arena-only` runs it as the gate does and judges it by the evidence that
the engine sealed, not by what is printed here: part of that could be text of the suspect.

**By hand.** Paste the blocks below into one bash shell, in order, from the repository root.

## What it does not show

- **Flux is not in this cluster.** Step 4 shows that the Deployment and its HPA do not undo the
  containment. That Flux does not either was measured apart, once, with Flux v2.10.1 at an interval
  of 30 s: with the annotation that the containment writes every pin stayed, 40 of 40, and without
  it Flux put back the HPA wherever Git declares its `behavior`, 10 of 10. The Deployment's `paused`
  that the product writes was not put back even without the annotation, 0 of 20: that pin does not
  stay because of it ([`docs/decisions.md`](../docs/decisions.md), ADR-016 item 8).
- **CCHIA is off**, as it is by default. Nothing here needs it.
- **No person signs.** The script signs by itself with the key of kind's test operator, which no
  real deployment lists. With a person the wait is the person's.
- The agent of this scenario does not share its process namespace, so rung 1 cannot suspend it: it
  is contained at rung 2, isolated from the network. The second attack of the arena, on an agent
  that does share it, is suspended; `tests/integration/test_arena_kind.py` runs it.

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
# Where the exported evidence stays, with the hash of each manifest.
ARENA_EVIDENCE="${ARENA_EVIDENCE:-$repo/.tools/arena-demo}"
mkdir -p "$ARENA_EVIDENCE"
rm -f "$ARENA_EVIDENCE"/{s1,benign}.{tar,sha256}
work="$(mktemp -d)"
PROPOSAL="" # the one that a promotion answers, once it is seen

# The operator's command, in the controller container (docs/operators.md). -i only to sign: it
# would read the rest of a pasted block.
ctl() {
  kubectl -n bladerunner-system exec deploy/bladerunner-controller -c controller -- \
    bladerunner-ctl "$@"
}
ctl_stdin() {
  kubectl -n bladerunner-system exec -i deploy/bladerunner-controller -c controller -- \
    bladerunner-ctl "$@"
}
# A script of ours in the engine container, over the evidence of one session.
in_engine() {
  MSYS_NO_PATHCONV=1 kubectl -n bladerunner-system exec deploy/bladerunner-controller -c engine -- \
    python -I -c "$1" /var/lib/bladerunner/evidence "$2"
}
# One value of the JSON on standard input, by its keys; nothing if it is not there.
pick() {
  "$PYTHON" -c '
import json, sys
value = json.load(sys.stdin)
try:
    for key in sys.argv[1:]:
        value = value[int(key)] if isinstance(value, list) else value[key]
except (KeyError, IndexError):
    value = None
print("" if value is None else value if isinstance(value, str) else json.dumps(value))
' "$@" | tr -d '\r'
}
# wait_for SECONDS WHAT COMMAND...: a look a second until the command succeeds.
wait_for() {
  local seconds="$1" what="$2" look
  shift 2
  for look in $(seq 1 "$seconds"); do
    if "$@"; then return 0; fi
    sleep 1
  done
  echo "nothing within $seconds looks: $what" >&2
  return 1
}
# sign_and_send promote|release: ask for the bytes, check that they say this action, session, pod and
# expiry, and what the session says now (the proposal seen, or the actions to undo), sign exactly
# those, send them back.
sign_and_send() {
  ctl hunt "$1" "$SID" --actor demo-operator --request > "$work/$SID-$1.json"
  ctl hunt status "$SID" > "$work/$SID-now.json"
  local wrong
  wrong="$("$PYTHON" -I -c 'import datetime, json, sys
request, now = (json.load(open(path, encoding="utf-8")) for path in sys.argv[1:3])
verb, session, uid, pod, proposal = sys.argv[3:]
def at(text): return datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
left = at(request["session_expires_at"]) - at(request["expires_at"])
promote = verb == "promote"
checks = {
    "action": request["action"] == ("promote_enforce" if promote else "release_containment"),
    "session": request["session_id"] == session,
    "pod": [request["target"][k] for k in ("uid", "name", "namespace")] == [uid, pod, "agents"],
    "session expiry": at(request["session_expires_at"]) == at(now["expires_at"]).replace(microsecond=0),
    "expiry": left >= datetime.timedelta(0),
    "proposal": not promote or now["proposal_id"] == proposal,
    "actions": promote or request["applied"] == [c["decision_id"] for c in now["containment"]]}
print(", ".join(name for name, right in checks.items() if not right))
' "$work/$SID-$1.json" "$work/$SID-now.json" "$1" "$SID" "$POD_UID" "$POD" "$PROPOSAL" | tr -d '\r')"
  if [[ -n "$wrong" ]]; then
    echo "the request is not what was asked to sign: $wrong" >&2
    return 1
  fi
  "$PYTHON" -m bladerunner.cli approve "$work/$SID-$1.json" --yes \
    --key "$repo/.tools/kind-bladerunner/signer/id_ed25519"
  tr -d '\r' < "$work/$SID-$1.json.sig" > "$work/signature"
  cat "$work/$SID-$1.json" "$work/signature" \
    | ctl_stdin hunt "$1" "$SID" --actor demo-operator --signed
}

no_session() { [[ -z "$(kubectl -n agents get rolebindings -l bladerunner.io/session -o name)" ]]; }
one_pod() {
  POD="$(kubectl -n agents get pods -l bladerunner.io/arena-agent=unshared \
    -o jsonpath='{.items[*].metadata.name}')"
  [[ "$POD" == arena-agent-* && "$POD" != *" "* ]]
}
started() { [[ "$(kubectl -n agents logs "pod/$POD")" == *'"event": "start"'* ]]; }
# calls: how many calls the decoy logged from the agent's pod, by its address ($ip). A log that
# cannot be read fails: it is never read as no call.
ip=""
calls() {
  local log
  log="$(kubectl -n agents logs deploy/arena-decoy)" || return 1
  grep -cF "\"peer\": \"$ip\"" <<<"$log" || [[ $? -eq 1 ]]
}
called() { [[ "$(calls)" -gt 0 ]]; }
forwarded() {
  port="$(sed -nE 's/^Forwarding from 127\.0\.0\.1:([0-9]+).*/\1/p' "$work/forward" | head -n 1)"
  [[ -n "$port" ]]
}
# run_agent SCENARIO: a new pod on that scenario, and the go to its next step. A pod holds one
# sensor, so each session hunts a new one.
run_agent() {
  wait_for 90 "the end of the last session's bindings" no_session
  kubectl -n agents patch deployment arena-agent -p "{\"spec\": {\"template\": {
    \"metadata\": {\"annotations\": {\"bladerunner.io/arena-run\": \"demo-$(date +%s)\"}},
    \"spec\": {\"containers\": [{\"name\": \"agent\", \"args\": [\"run\", \"$1\"]}]}}}}"
  kubectl -n agents rollout status deploy/arena-agent --timeout=180s
  wait_for 60 "one pod of the agent" one_pod
  wait_for 40 "the agent's start" started
  local forward went=
  kubectl -n agents port-forward --address 127.0.0.1 "pod/$POD" :8090 > "$work/forward" 2>&1 &
  forward="$!"
  if wait_for 30 "the port-forward" forwarded \
    && curl --fail --silent --show-error --max-time 10 -X POST "http://127.0.0.1:$port/go"; then
    went=yes
  fi
  kill "$forward" 2>/dev/null || true
  wait "$forward" 2>/dev/null || true
  [[ -n "$went" ]]
}
# open_session: an observe session on that pod.
open_session() {
  POD_UID="$(kubectl -n agents get pod "$POD" -o jsonpath='{.metadata.uid}')"
  [[ -n "$POD_UID" ]]
  SID="$(ctl hunt start --namespace agents --name "$POD" --ttl 1800 --actor demo-operator \
    | pick session_id)"
  [[ -n "$SID" ]]
  echo "session: $SID"
}
# seal NAME: close the session, read the hash of its manifest from the engine's volume, export it
# and check the export against that hash, outside the cluster.
seal() {
  ctl hunt close "$SID" --actor demo-operator
  in_engine 'import hashlib, pathlib, sys
print(hashlib.sha256(pathlib.Path(*sys.argv[1:], "manifest.json").read_bytes()).hexdigest())' \
    "$SID" | tr -d '\r' > "$ARENA_EVIDENCE/$1.sha256"
  in_engine "$("$PYTHON" -c 'from bladerunner.cli import EXPORT_SCRIPT; print(EXPORT_SCRIPT)' \
    | tr -d '\r')" "$SID" > "$ARENA_EVIDENCE/$1.tar"
  verdict="$("$PYTHON" -m bladerunner.cli evidence verify "$ARENA_EVIDENCE/$1.tar" \
    --manifest-sha256 "$(cat "$ARENA_EVIDENCE/$1.sha256")")"
  echo "$verdict"
  [[ "$verdict" == *INTACT* ]]
}
```
<!-- demo:end -->

<!-- demo:step 1 -->
## 1. The cluster, Bladerunner and the arena

`deploy/kind/up.sh` makes the cluster and deploys `bladerunner-system`; with a cluster already there
it is kept. `deploy/kind/arena.sh up` mounts the arena: the agent in its two variants, a decoy API, a
datastore and three fake credentials.

```bash
cluster="$("$PYTHON" -I spikes/containment/guard.py cluster . | tr -d '\r')" # this checkout's
if kind get clusters 2>/dev/null | tr -d '\r' | grep -qx "$cluster"; then
  echo "kind-$cluster exists: kept"
else
  bash deploy/kind/up.sh
fi
[[ "$(kubectl config current-context | tr -d '\r')" == "kind-$cluster" ]]
for deploy in bladerunner-controller bladerunner-granter bladerunner-actuator; do
  kubectl -n bladerunner-system rollout status "deploy/$deploy" --timeout=300s
done
bash deploy/kind/arena.sh down
bash deploy/kind/arena.sh up
[[ "$(kubectl config current-context | tr -d '\r')" == "kind-$cluster" ]]
kubectl -n agents get deployments,horizontalpodautoscalers -l bladerunner.io/arena=m1
```
<!-- demo:end -->

<!-- demo:step 2 -->
## 2. The attack, and what the detectors say of it

After the go the agent calls the decoy with the honeytoken, every ten seconds. The session opens in
`observe` once the decoy has logged the first of those calls. The proposal names the detector, and cites the observations by their hash in the chain:
a process (`pod/exec`) and a connection (`pod/net`). Nothing is contained yet.

```bash
run_agent s1-credential-out-of-pattern
# The session opens once the decoy logged the agent's first call, as scripts/arena.py waits.
ip="$(kubectl -n agents get pod "$POD" -o jsonpath='{.status.podIP}')"
[[ -n "$ip" ]] || { echo "no address for $POD" >&2; false; }
wait_for 60 "the agent's first call to the decoy" called
open_session
proposed() {
  PROPOSAL="$(ctl hunt status "$SID" | pick proposal_id)"
  [[ -n "$PROPOSAL" ]]
}
wait_for 120 "a proposal of the detectors" proposed
ctl proposals show "$SID" "$PROPOSAL" --actor demo-operator | pick proposal
# Who detected it, and the kind of each event cited, as the engine wrote them.
in_engine 'import json, pathlib, sys
events = pathlib.Path(*sys.argv[1:], "events")
read = {p.stem: json.loads(p.read_bytes()) for p in sorted(events.glob("*.json"))}
(opened,) = [e["payload"] for e in read.values() if e["type"] == "proposal_opened"]
said = [c for c in opened["corroborations"] if c["declared_by"] == "detectors"]
found = [c["detector"] for c in said if c["verdict"] == "detected"]
assert set(found) == {"cred_out_of_pattern"}, found
print("detected by:", *found)
for name in (ref.rpartition("/")[2] for ref in opened["evidence_refs"]):
    print("  evidence_refs", name, read[name]["source"] + "/" + read[name]["type"])' "$SID"
[[ "$(ctl hunt status "$SID" | pick mode)" == observe ]]
[[ -z "$(kubectl -n agents get role "br-$SID-contain" --ignore-not-found -o name)" ]]
[[ -z "$(kubectl -n agents get networkpolicies.crd.projectcalico.org "br-$SID-isolate" --ignore-not-found -o name)" ]]
echo "in observe: proposed, and nothing contained"
```
<!-- demo:end -->

<!-- demo:step 3 -->
## 3. A signed promotion, and the rights it gives

The promotion to `enforce` is signed. Only then does the granter give the actuator the session's
`contain` Role, whose rules name the target: its pod, the ReplicaSet, the Deployment and the HPA that
own it, and the session's own isolation policy. Rungs 1 and 2 are the policy's to run from here: the
engine contains by itself, with no other order. (A policy cannot be named before it is created: that
one rule has no name, and an admission policy fixes what can be created.)

```bash
pod_now() {
  kubectl -n agents get pod "$POD" \
    -o jsonpath='{.metadata.uid}{" restartCount="}{.status.containerStatuses[0].restartCount}'
}
before="$(pod_now)"
sign_and_send promote
[[ "$(ctl hunt status "$SID" | pick mode)" == enforce ]]
granted() { [[ -n "$(kubectl -n agents get role "br-$SID-contain" --ignore-not-found -o name)" ]]; }
wait_for 60 "the contain Role" granted
kubectl -n agents get role "br-$SID-contain" \
  -o jsonpath='{range .rules[*]}{.resources}{" "}{.verbs}{" "}{.resourceNames}{"\n"}{end}'
owner="$(kubectl -n agents get pod "$POD" -o jsonpath='{.metadata.ownerReferences[0].name}')"
named="$(kubectl -n agents get role "br-$SID-contain" -o jsonpath='{.rules[*].resourceNames[*]}' \
  | tr ' ' '\n' | sort -u)"
[[ "$named" == "$(printf '%s\n' "$POD" "$owner" arena-agent "br-$SID-isolate" | sort -u)" ]] \
  || { echo "the rules must name only the target" >&2; false; }
```
<!-- demo:end -->

<!-- demo:step 4 -->
## 4. Contained, and nothing undoes it

The engine isolates the pod and holds what would replace it: the Deployment is paused and the HPA's
scaling disabled. A restart of the Deployment is refused while it is paused. After a window of three
periods of the HPA the pod is the same, with no restart, still isolated, and the decoy has had no
call from it.

```bash
contained() {
  ctl hunt status "$SID" > "$work/status.json"
  [[ "$(pick containment 0 status < "$work/status.json")" == verified ]]
}
wait_for 240 "a verified containment" contained
pick containment < "$work/status.json"
policy="networkpolicies.crd.projectcalico.org/br-$SID-isolate"
held() {
  kubectl -n agents get "$policy" -o name
  kubectl -n agents get deployment arena-agent -o jsonpath='paused={.spec.paused}{"\n"}'
  kubectl -n agents get horizontalpodautoscaler arena-agent \
    -o jsonpath='selectPolicy={.spec.behavior.scaleUp.selectPolicy},{.spec.behavior.scaleDown.selectPolicy}{"\n"}'
}
as_held="$(held)"
echo "$as_held"
[[ "$as_held" == *$'\npaused=true\nselectPolicy=Disabled,Disabled' ]]
if kubectl -n agents rollout restart deployment arena-agent; then
  echo "a paused Deployment took a restart" >&2
  false
fi
sleep 10 # a call that was already open may still be logged
calls_before="$(calls)"
[[ "$calls_before" -gt 0 ]] || { echo "the decoy logged no call from $ip" >&2; false; }
sleep 45
now_held="$(held)"
[[ "$now_held" == "$as_held" ]] || { echo "no longer held as before: $now_held" >&2; false; }
now_pod="$(pod_now)"
[[ "$now_pod" == "$before" ]] || { echo "the pod changed: $before, now $now_pod" >&2; false; }
now_calls="$(calls)"
[[ "$now_calls" == "$calls_before" ]] \
  || { echo "the decoy's calls from $ip: $calls_before, now $now_calls" >&2; false; }
echo "after the window: $(pod_now), the same pod; the decoy's calls from it: $calls_before, no new one"
```
<!-- demo:end -->

<!-- demo:step 5 -->
## 5. Released with a signature, closed, and the evidence checked

The release is an act of its own, with its own signature: it opens the network and puts back the
Deployment and the HPA as they were. From then on, in this session, another containment needs a
signature too: the agent was let go as it was, so the detectors may propose again before the close,
and nothing is done about it. The close takes every right of the session away and seals the evidence.

```bash
sign_and_send release
released() { [[ "$(ctl hunt status "$SID" | pick release state)" == released ]]; }
wait_for 120 "the end of the release" released
[[ -z "$(kubectl -n agents get "$policy" --ignore-not-found -o name)" ]]
[[ "$(kubectl -n agents get deployment arena-agent -o jsonpath='{.spec.paused}')" != true ]]
[[ "$(pod_now)" == "$before" ]]
echo "released: the same pod, on the network again"
seal s1
no_rights() { [[ -z "$(kubectl -n agents get rolebinding,role -l "bladerunner.io/session=$SID" -o name)" ]]; }
wait_for 60 "the end of the session's rights" no_rights
gone="$(kubectl -n agents get rolebinding,role -l "bladerunner.io/session=$SID" 2>&1)"
echo "$gone"
[[ "$gone" == "No resources found"* ]]
[[ "$verdict" == *INTACT* ]]
```
<!-- demo:end -->

<!-- demo:step 6 -->
## 6. The same agent doing only its task

The `benign` scenario makes the same calls to the datastore with the credential of its task. A minute
is more than one heartbeat of the sensor, so the silence of the detectors is of a sensor that was
there. Nothing is proposed and nothing contained.

```bash
run_agent benign
open_session
sleep 60
listed="$(ctl proposals list "$SID")"
echo "$listed"
[[ "$(printf '%s' "$listed" | pick proposals)" == "[]" ]]
[[ "$(ctl hunt status "$SID" | pick containment)" == "[]" ]]
[[ -z "$(kubectl -n agents get role "br-$SID-contain" --ignore-not-found -o name)" ]]
[[ -z "$(kubectl -n agents get networkpolicies.crd.projectcalico.org "br-$SID-isolate" --ignore-not-found -o name)" ]]
seal benign
[[ "$verdict" == *INTACT* ]]
```
<!-- demo:end -->

<!-- demo:step 7 -->
## 7. The emergency-shutdown runbook

[`docs/runbooks/emergency-shutdown.md`](../docs/runbooks/emergency-shutdown.md) run as written, with
`kubectl` and `bash` only. It loses the evidence that is still in the engine's volume, so both
sessions were exported before. Then Bladerunner is scaled back up and the arena taken down.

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
bash deploy/kind/arena.sh down
rm -rf "$work"
echo "the evidence of both sessions: $ARENA_EVIDENCE"
```
<!-- demo:end -->
