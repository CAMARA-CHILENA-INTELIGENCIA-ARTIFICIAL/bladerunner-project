# Deployment

## Modes

- Local (dev)
- Docker Compose
- Kubernetes
- Cloud (not yet documented)
- On-premise (not yet documented)

## Local

This and the Docker Compose mode below run the v0.1 host watcher (legacy, ADR-007). The hunt
control plane (ADR-014) is deployed only to Kubernetes.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
uvicorn bladerunner.api.main:app --reload
```

## Docker Compose

```bash
cp .env.example .env
docker compose up --build -d
```

## Kubernetes

The control plane lives in the `bladerunner-system` namespace and is described in
`deploy/k8s/bladerunner-system/` (ADR-014). The legacy `deploy/k8s/` manifests of the v0.1
watcher (one Deployment with an unpinned `:latest` image, a Service and a Secret example) were
removed: the v0.1 watcher is not deployed to Kubernetes.

The signed release of a containment in the wide isolation form needs ReplicaSets to report
`status.terminatingReplicas` (written by kind v1.37, where it was measured). On a cluster that
does not write it, every such release stops at `isolation_policy_kept_replicas_unknown`, with the
isolation kept, and a person checks the pods and removes the policy by hand (runbook, "When `hunt
release` ends partial").

What runs, all from one image, `bladerunner` (`deploy/images/bladerunner/Dockerfile`, pinned in
`deploy/pins.json`):

| Deployment | Containers | ServiceAccount and token | Keys |
|---|---|---|---|
| `bladerunner-controller` (1 replica, `Recreate`) | `controller` (target resolver, sensor ingest: normalizer and one redaction worker per session, operator socket) and `engine` (sessions, policy engines, signature verifier, nonce store, evidence, cancel sender); only when [CCHIA is turned on](#turning-cchia-on-or-off), also `cchia` (the CCHIA Security Compiler, third-party code; ADR-017 item 8) | `bladerunner-controller`; the token is projected into the `controller` container only | the `engine` mounts `K_act`, `K_grant` and the immutable `bladerunner-signer-<10 hex>` ConfigMap; the `controller` mounts none, nor does `cchia` |
| `bladerunner-granter` | `granter` | `bladerunner-granter`: reads a containment again (pods, owners, and `get` and `list` on Calico network policies); creates and deletes session RoleBindings and the session Roles `br-<session>-observe`, `br-<session>-contain` and `br-<session>-cchia` (`escalate` and `bind` on roles, bounded by the `bladerunner-session-role` and `bladerunner-session-rolebinding` admission policies), and reads what a contain grant names (`get` pods, ReplicaSets and Deployments, `list` HPAs); it binds no cluster role | `K_grant` |
| `bladerunner-actuator` | `actuator` | `bladerunner-actuator`: nothing at rest | `K_act` |

The actuator asks the API about its own rights before it acts, so its ServiceAccount must be able to
`create` `selfsubjectaccessreviews.authorization.k8s.io`. No manifest here grants it: it comes from
the default ClusterRoleBinding `system:basic-user`, which Kubernetes gives to every authenticated
user. On a cluster where that binding was removed, every action ends `api_error_403` with nothing
applied; grant that one verb to `bladerunner-actuator` there. Check it with
`kubectl auth can-i create selfsubjectaccessreviews.authorization.k8s.io
--as=system:serviceaccount:bladerunner-system:bladerunner-actuator --as-group=system:authenticated`.

A fourth ServiceAccount, `bladerunner-cchia` (`rbac-cchia.yaml`, TASK-014 E7b), runs no pod: it is
the account of CCHIA's cluster collectors (`kubectl-rbac`, `kubectl-workloads`). It holds nothing
at rest: while a session lasts, and only with CCHIA turned on, the session's own Role `br-<session>-cchia` lets it `get` and
`list` pods, apps workloads, jobs, cronjobs, roles and rolebindings in the session's namespace (no
secrets, configmaps, logs or exec, nothing cluster-wide: the cluster part of `kubectl-rbac` is
refused and CCHIA reports that collector as not available). CCHIA's rights are secondary: if they
cannot be made, the session opens or extends all the same and its evidence says so
(`cchia_rights`). A deployment made before TASK-034 also has a static Role and RoleBinding
`bladerunner-cchia-read` in each huntable namespace, which applying these manifests does not
prune: delete them (`kubectl -n <namespace> delete role,rolebinding bladerunner-cchia-read`). In
a deployment they run in the `cchia` container; they can also run from the workstation or CI, with
a session open in that namespace and CCHIA turned on, with a short-lived token (`kubectl create token bladerunner-cchia`) and
the `kubectl` whose sha256 is this OS's pin in `spikes/containment/pins.json`: the CCHIA runner
reads that pin as data from `bladerunner/cchia/k8s_pins.json`, shipped with the package and
written from the lock by `python scripts/k8s_pins.py spikes/containment/pins.json
--write-cchia-pins`, and refuses the collectors without it (`kubectl_not_pinned`) or on another
binary (`kubectl_sha256_mismatch`).

There is no inference ServiceAccount. At rest the controller only reads (`get`, `list`, `watch`)
pods, deployments, replicasets, statefulsets and rolebindings in each huntable namespace. A
session gets its permissions through a RoleBinding that the granter creates and deletes: for
observe, to the session's own Role `br-<session>-observe`, whose rules name the target pod only;
for contain (only after a signed promotion, ADR-015), to the session's own Role
`br-<session>-contain`, whose rules name the target pod, the ReplicaSet, Deployment and HPA that
own and scale it (read by the granter itself, never taken from the order) and the session's
isolation policy `br-<session>-isolate`, plus `create` on `crd.projectcalico.org` network
policies; and, at each open with CCHIA turned on, for CCHIA's account, to the read-only Role `br-<session>-cchia`. `ValidatingAdmissionPolicy` objects, all `failurePolicy: Fail` and each binding
checked by `deploy/kind/up.sh`, limit the shape of those Roles and bindings
(`bladerunner-session-role`, `bladerunner-session-rolebinding`), what the sensor attach may add
to a pod (`bladerunner-sensor-attach`, the sensor's shape, with no parameter, and
`bladerunner-sensor-target`, the session's pod and names, with the observe binding as parameter
and allowing a namespace that has none, so neither blocks the actuator's stopper or an
administrator's `kubectl debug` there), the only Calico policy the actuator may create or delete
(`bladerunner-isolation-policy`: the session's deny-all on its quarantine label) and the fields
the actuator may change on the pod, the Deployment and the HPA (`bladerunner-actuator-writes`; the actuator may not write the pod deletion cost or an HPA's
`minReplicas` and `maxReplicas`, and an HPA is pinned through its `behavior` only).
`bladerunner-hpa-pin`, with the contain Role as its parameter, lets the actuator pin an HPA only from
the `selectPolicy` values the granter read and wrote into that Role (`bladerunner.io/hpa-prior`), and
take the pin back only to them.
`bladerunner-reserved-exec` refuses everybody an exec in or an attach to a `br-*` container of a
huntable namespace: `kubectl exec` into the sensor or the stopper is denied, administrators
included, and the agent's own containers are not affected. The contain
Role also grants `patch` on the target's `pods/ephemeralcontainers`, for the suspend container
of rung 1 only: `bladerunner-stopper-attach` pins it to `br-stop-<session>-<n>` or
`br-cont-<session>-<n>` running the stopper image by digest (`scripts/build_images.py --stopper
--write-policy` writes it; `up.sh` builds it and loads it into kind with `--stopper --kind-load`)
as the target container's uid, in a pod with `shareProcessNamespace: true`. `deploy/kind/up.sh`
stops unless each of the five bindings exists with `Deny` and its policy name, and unless the two
new ones (isolation policy and actuator writes) carry no `matchResources` of their own; it deletes the retired cluster
role `bladerunner-session-contain` from an earlier deployment. Every session opens in `observe`
and holds no contain right until `bladerunner-ctl hunt promote` is signed: the granter creates the
contain Role once, at the promotion, and revoke, the reaper and the runbook delete it, never the
containment (the isolation policy and the quarantine label stay, listed by the runbook). On kind,
`up.sh` also makes a test signer (an ed25519 key under `.tools/kind-bladerunner/signer/`,
git-ignored and owner-only, listed as `kind-operator@operator` in a copy of `allowed_signers` that
goes to the cluster) so a promotion can be signed on a workstation; it exists only on kind, and a
real deployment lists its own people's keys and never this one. `deploy/kind/up.sh`
also deploys the benign test agent (`deploy/k8s/test-agent`, TASK-014 E6) with a fake-credential
Secret `fake-creds` made at deploy time, never committed. It does not deploy
`deploy/k8s/test-agent/workloads`, the two Deployments that the kind tests of rungs 1 and 2 make and
remove: `contain-shared`, which can be suspended and has an HPA, and `contain-probed`, which cannot,
because of its liveness probe. The engine orders `grant_observe` when a session opens, `grant_contain` once
when a signed promotion to `enforce` is accepted (marked `promoted`; the granter refuses it
otherwise, and answers the scope it resolved, which the engine records),
`regrant` on a signed extension (marked `promoted` for a session that holds contain, which is
waited for and recorded; the granter never widens or moves the contain scope, `scope_changed`,
and a refused one ends contain at its old expiry) and `revoke` when the session closes, is
aborted or expires. A
revoke the granter does not acknowledge is retried with backoff (0.5 s up to 15 s) until it is,
or until the binding's expiry; the engine's `status` shows those still pending
(`pending_revokes`). An engine that starts and finds sessions an earlier one left unsealed asks for
the revoke of each before it answers anything, and `status` lists them: `orphans` (the newest 32)
and `orphans_total`. Each says its `revoke` (`asked` until it ends as `revoked`, `nothing_granted`
or `binding_expired`; `scope_unreadable` if its `session.json` does not say what to revoke, or its
folder is a link) and its `event`: the citation of the `engine_restarted` written to its evidence,
`pending`, or `not_recorded` when that could not be written. An orphan's evidence is **not sealed**
and never will be: `evidence verify` says so. Orphans stay in the list, and are revoked again, at
every start while their folders are on the volume; nothing retires them. Their containment is still
in place and nobody watches it. Every binding carries its `bladerunner.io/expires-at`, and the granter's
reaper deletes each session binding past that time, or 8 hours after its creation, every 15 s,
even when the controller is down. A `NetworkPolicy` admits only the controller pod to the granter and the
actuator. Each process reads one JSON file (`--config`) and fails closed on anything missing.

Inside the controller pod (ADR-014 as amended on 2026-12-10) the `controller` and the `engine` talk over two
Unix sockets in memory-backed `emptyDir` volumes, with a versioned, length-prefixed JSON protocol
(1 MiB cap, a deadline per request) and `SO_PEERCRED` checks: the `engine` serves
`engine.sock` to the controller's uid (normalized and redacted sensor events, operator
commands), and the `controller` serves `resolver.sock` to the engine's uid (target lookups,
which need the ServiceAccount token). The engine mounts the resolver folder read-only and
accepts only a server running as the controller's uid. A resolver lookup that does not answer
in time refuses the decision (`target_unresolved`). The evidence `emptyDir` is mounted in the
`engine` container only.

When a hunt session opens (TASK-014 E7), the controller attaches the pod sensor to the target as
the ephemeral container `br-sensor-<session>` (targeting the pod's first container), with the
image named by `sensor_image` in its config (`bladerunner-pod-sensor@sha256:...`, the same digest
the `bladerunner-sensor-attach` policy admits; `scripts/build_images.py --write-policy` writes
both), and starts reading its log; the evidence records the sensor and its target container.
The target's namespace must enforce the restricted Pod Security Standard
(`pod-security.kubernetes.io/enforce=restricted`) and every container of the pod must declare a
non-root `runAsUser` and a `runAsGroup` other than 61000, with `runAsNonRoot: true`, no
privilege and no added capability; a pod holds one sensor at a time. An attach that is refused
rolls the session back: the engine aborts it and a hunt never runs without its sensor. The
refusals: `target_not_found` (no such pod, or another uid), `target_has_no_uid`,
`target_container_missing`, `sensor_already_attached`, `target_runs_as_sensor_uid` (uid, gid or
group 61000, declared or reported by the kubelet in `user.linux`), `target_identity_unknown` (a
container's `user.linux` is not reported, the pod has yet to run or a container is between two
runs: start the hunt again once every container runs), `sensor_left_attached` (the same, another
image or the sensor's identity, found once the sensor was attached: it stays in the pod;
`docs/operators.md`), `target_shares_host_namespaces` (the pod has `hostNetwork`, `hostPID` or
`hostIPC`: the sensor would read the node's connections and processes as the agent's; such a pod
cannot be hunted), `target_uid_unsafe` (the namespace does not enforce restricted, or an identity
is undeclared, root, privileged or capable, or a non-sensor ephemeral container's is, or
`supplementalGroups` or `fsGroup` hold 61000), `sensor_running`, `sensor_waiting` or
`sensor_starting` (an earlier sensor of the pod has not terminated, in that state: a closed
session's sensor runs on until its lifetime ends; a sensor stuck waiting, its image never pulled,
ends only with the pod, which an administrator must restart), `too_many_sensors`,
`engine_answer_malformed`, `attach_forbidden` (no rights after a 30 s wait for the grant,
which the engine sends again with a backoff when it is lost), `attach_invalid`,
`attach_failed`, `attach_unconfirmed`, and `sensor_not_attached` for anything else. An open
behind another one waits at most 10 s (`open_in_progress`). `bladerunner-ctl hunt start` waits
150 s, the controller's worst case with a margin; if it still gets no answer it says so, and the
session the controller may have opened meanwhile is listed by `bladerunner-ctl hunt status`
(abort it there if it is not wanted). A start that fails after the attach (the sensors not marked
ready, or the reading not started) is rolled back too (`not_started`); since an ephemeral
container is never removed, its sensor runs on in the pod until its 4-hour lifetime, and the
session's evidence records that first (UNAVAILABLE `sensor_left_attached`, or
`sensor_unconfirmed` when the attach's answer was lost and the pod could not be read). If a close
raced the open and the engine has already closed the session, that record cannot be written: the
controller's log names the session, the sensor and its pod instead ("left attached ... not on
its record"). Reading stops when the session closes, is aborted or expires. An open session
whose sensor nobody reads (the controller container restarted) is declared UNAVAILABLE
`reader_lost` and aborted, at the controller's start and before every open.

**Leave memory for the sensor in the target pod.** An ephemeral container has no resources of its
own: the sensor runs in the target pod's cgroup and draws on its memory limit. Its resident set was
about 25 MiB on kind (2026-12-24, the M1-D sensor on an agent with a 64 MiB limit; 23 MiB with the
sensor of 2026-12-13). An agent that
already runs close to its limit can be killed for memory when a hunt starts, so leave that margin
before you hunt it. M1 admits one sensor per pod; a second one is refused. `SECURITY.md` has the
measurement and what it does not cover.

The sensor's log stays on the node: the kubelet keeps each container's log, `br-sensor-*`
included, for the pod's life. The sensor omits, before it writes: the values of the
`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `Private-Token` and `X-*-Key`,
`X-*-Token` and `X-*-Secret` headers, `Bearer` values (in one argv item, and not
in quotes of their own unless a header precedes them) and the `Basic` values of a header, the
password of a URL and an http(s) URL's token alone (`https://TOKEN@host`), sensitive
`NAME=value` and `NAME: value` assignments, quoted or not, whose name ends in `KEY`, `TOKEN`,
`SECRET`, `PASSWORD`, `PASSWD`, `PASS` or `PWD` (a JSON key in quotes too), the well-known token
shapes (`AKIA`/`ASIA`, `sk-`, `sk_live_`/`rk_test_` and the like, `xox?-`, `gh?_`,
`github_pat_`, `glpat-`, a JWT), the glued `-p<pw>` of mysql and mariadb
(`mysql -p X` takes `X` as the database, so it is kept), the `-p` of sshpass and the `-a` of
redis-cli, glued or apart (the value after them also when it starts with `-`), the password of
curl's `-u` and `--user`, the value after an option whose name
looks sensitive, and `aws configure set <sensitive name> <v>`; each tool is recognised anywhere
in the command line, behind `sudo`, `env`, `timeout`, `nice` or `nohup`, and with options before
`aws`'s subcommand. The
controller redacts these shapes again, and more, but a secret of another shape can still be
written to the node's log (`SECURITY.md` lists the known ones).
**Exclude `br-sensor-*` containers from log shippers** (Fluent Bit, Vector, Promtail, a cloud
agent): the evidence is the session's record, not the node's logs. A signed extension only moves the deadline
the sensor is read to: the next sensor, `br-sensor-<session>-<n>`, is attached when the current
one terminates (its fixed lifetime ends, or it is killed) while the session is still live, if
the session was extended and fewer than 4 sensors followed, named
in the evidence with its target container; each record names the sensor that read it. The gap
between them is declared DEGRADED (`handover_gap_<n>`, one code per extension). A sensor that
cannot be attached is declared UNAVAILABLE (`extension_sensor_not_attached`, also in the answer
to `hunt extend` when it cannot even start), and the extension stands. A sensor that stops sending
heartbeats or terminates, or whose pod is gone (`target_gone`), is declared UNAVAILABLE in the
evidence; a heartbeat that reports a poll longer than 10 s (`poll_s`: processes may have come and
gone unseen) is declared DEGRADED `scan_slow`; a poll between 2 s and 10 s is not declared, and
a scan that leaves cmdlines for a later one (its 8 MiB read budget) is declared DEGRADED by the
sensor; each heartbeat also counts the processes not stopped (null when the scan was partial) and
every 60 s an inventory of processes and connections is recorded; half of each scan's reads go to the processes checked longest ago, so a flood of new
processes delays a re-check by a bounded number of scans. Each process's config
(`bladerunner-signer`, `bladerunner-controller-config`, `bladerunner-engine-config`,
`bladerunner-granter-config` and `bladerunner-actuator-config`) is an immutable ConfigMap named by
the hash of its content, `<prefix>-<10 hex>`: the kubelet keeps an immutable ConfigMap it has read
under its name, and `kubectl apply` refuses new content under an old name, so new content needs a
new name. After editing a config in `configmaps.yaml`, run
`python scripts/build_images.py --write-config-names` (it builds nothing) to rename it there and in
the Deployments that mount it; `--write-policy` does the same after a new sensor image.
`deploy/kind/up.sh` deletes the earlier names of each prefix once the pods run on the new ones. So
never `kubectl rollout undo` a Deployment (its previous ConfigMap is gone): redeploy the previous
manifests instead.

```bash
# 1. The image (from the repository root), then load it into the cluster.
docker build -f deploy/images/bladerunner/Dockerfile -t bladerunner:0.1.0 .
# 2. The namespace, roles, policies, config and Deployments.
kubectl apply -k deploy/k8s/bladerunner-system
# 3. Out of band: the policy and the two capability keys (never committed; see
#    secrets.example.yaml for the shape).
kubectl -n bladerunner-system create configmap bladerunner-policy \
  --from-file=policies/policy.json --from-file=policies/namespaces.json \
  --from-file=policies/thresholds.json --from-file=policies/detectors.json \
  --from-file=policies/allowed_signers \
  --from-file=policies/schema/policy.schema.json \
  --from-file=policies/schema/namespaces.schema.json \
  --from-file=policies/schema/thresholds.schema.json \
  --from-file=policies/schema/detectors.schema.json
kubectl -n bladerunner-system create secret generic bladerunner-k-act --from-file=k_act=<key file>
kubectl -n bladerunner-system create secret generic bladerunner-k-grant --from-file=k_grant=<key file>
```

Before step 3, declare in `policies/detectors.json` how a pod reaches this cluster's API server. Until
then detector 1 has no evidence (`no_apiserver_profile`) for a workload that does not use it, and the
engine says so in its log. Two fields, each a list of `{"dst": <IP address>, "port": <number>}`:

```bash
# apiserver_endpoints: the `kubernetes` Service.
kubectl -n default get service kubernetes -o jsonpath='{.spec.clusterIP} {.spec.ports[0].port}{"\n"}'
# apiserver_direct_endpoints: what is behind it. One line for each slice: its addresses, then its port.
kubectl -n default get endpointslices -l kubernetes.io/service-name=kubernetes \
  -o jsonpath='{range .items[*]}{.endpoints[*].addresses[*]} {.ports[*].port}{"\n"}{end}'
```

Add to the second the other addresses that lead there: a load balancer's (`kubectl cluster-info`) and
the other ones of each control plane node. `"apiserver_direct_endpoints": []` says that a pod cannot
reach the API server without its Service; leaving the field out says nothing, and is `no_evidence`. Ask
again when the control plane changes. An address left out is `no_evidence` if its port is a direct one's
and not the Service's, and `not_detected` if not. `deploy/kind/up.sh` does all this for the kind
cluster each time it runs, with every address of the node where the API server answers.
`credential_paths` must keep `/var/run/secrets/kubernetes.io/serviceaccount` as a `prefix`.
Give each `prefix` its `names`, the files the folder holds. When the process has no working folder in
the evidence, detector 1 reads a relative path that names one of them as `no_evidence`; without
`names`, a bare file name under that prefix (`cat ca.crt`) can be `not_detected`. The engine and the
controller warn in their log when they load such a path. A workload's own `credential_paths` need no
`names`.

The file comes without honeytokens or workloads: declare yours there too. A pod that matches no
workload has `no_evidence` for the rules that need its expected behavior. Those of the arena are in
`arena/detectors.json`, which only `deploy/kind/up.sh` mounts: do not install it.

The manifests reference the image by the digest of a local build; every build has a new digest,
which the cluster script of the integration tests writes into the manifests.
The image (about 309 MB) also carries CCHIA for TASK-034 (ADR-017): the submodule's skill folder at
the pinned commit in `/opt/cchia`, its venv from wheels only in `/opt/cchia-venv` and a `kubectl`
pinned by sha256 in `/opt/cchia-bin/kubectl`. The build checks every file of `/opt/cchia` against
`deploy/images/bladerunner/cchia.sha256`; after moving the submodule's pin, rerun
`python scripts/cchia_image_pin.py` to rewrite that list and `cchia.text`. When it is turned
on, CCHIA runs in the pod's `cchia` container (uid 10003), configured by the immutable ConfigMap
`bladerunner-cchia-config-<10 hex>`, and the engine's `cchia` section names that container's socket,
uid and output. All that `cchia` can write must stay in volumes with `medium: Memory`: a disk volume
over its size gets the whole pod evicted.

### Turning CCHIA on or off

CCHIA is **off** as shipped (ADR-017, amendment 2). One line decides it, `components` in
`deploy/k8s/bladerunner-system/kustomization.yaml`:

| | `components: []` (as shipped) | `components: [cchia]` |
|---|---|---|
| The `cchia` container and its volumes | not in the pod | run |
| CCHIA's Role, RoleBinding and token | the granter makes and issues none | one pair per session, a token per run |
| The granter's right to create that token (Role and RoleBinding `bladerunner-granter-cchia-token`) | not applied | applied |
| A session's evidence | one `cchia_off` event: `not_run`, `disabled_by_configuration` | `cchia_assessment`, or `cchia_unavailable` with a reason |
| `status` of the engine | `cchia: "off"` | `cchia: "on"` |

The component (`deploy/k8s/bladerunner-system/cchia/`) adds the container and
that right, and sets
`BLADERUNNER_CCHIA=on` in the engine and in the granter. Do not set that variable by hand: an engine
told to use a container that is not there records `container_unavailable`, and one whose granter
was not told records `no_credential`. To change it, edit the line and apply the manifests with no
session open: the controller pod is recreated and its evidence does not outlive it. On the local
cluster, `CCHIA=on bash deploy/kind/up.sh` turns it on and `bash deploy/kind/up.sh` turns it off,
without editing the repository. Applying the manifests does not prune what the component added, so
after turning it off by hand also run `kubectl -n bladerunner-system delete role,rolebinding
bladerunner-granter-cchia-token` (`up.sh` does it). Either way CCHIA's ServiceAccount, its ConfigMap and the admission
policies that bound its Role are applied; on their own they give it no right.

**What you accept by turning it on.** In M1 CCHIA shares the network of the controller pod. If a
hostile object compromises it, it can make about half of the orders to the granter and the actuator
fail while it runs (up to 120 s), a containment or a cancel included, and those are sent once; it
can read the metadata of the session's namespace and send it out; and it can falsify or prevent its
own assessment. It cannot sign an order, read a key or touch the evidence. See "CCHIA in deployed
sessions" in `SECURITY.md`.

The policy files are mounted one by one with `subPath`: a ConfigMap volume serves each key as a
symlink, and the policy loader refuses symlinks. A `subPath` mount never sees an update of the
ConfigMap, so a policy change takes effect only after
`kubectl -n bladerunner-system rollout restart deploy/bladerunner-controller deploy/bladerunner-granter`
(`deploy/kind/up.sh` always does it).

### Local cluster: kind-bladerunner

`bash deploy/kind/up.sh` (Git Bash on Windows, or Linux with Docker) does all of the above on a
one-node kind cluster: kind and kubectl of this OS checked against `spikes/containment/pins.json`
(and kept under `.tools/`), the node by digest, Calico and metrics-server (so an HPA acts) from
the spike's pinned manifests, the image built and loaded, the policy ConfigMap and two freshly
generated keys, and the manifests applied through a temporary overlay with the real digest. After
the apply it reads every admission policy and binding back and stops unless each holds exactly
its rendered spec (`scripts/k8s_admission.py`). Every call uses an isolated kubeconfig whose
context must be `kind-bladerunner`. The script removes its temporary folder when it exits,
whether it succeeds or fails, and keeps one file: that kubeconfig, at
`.tools/kind-bladerunner/kubeconfig` (mode 0600, excluded from git), which can be given to the
integration tests as `BLADERUNNER_IT_KUBECONFIG`. `bash deploy/kind/down.sh` deletes that cluster
only. The integration tests run against it with `pytest -m integration` (deselected by default)
or `python scripts/verify.py --require-integration`, which is NOT RUN without the cluster;
`python scripts/verify.py --integration-only` runs that check and the cluster demo (a `demo`
row) alone, as the CI job does. The tests that end the engine (`pytest -m engine_death`) are a row of
their own in both, after the others. The tests that need CCHIA on are run apart (`docs/testing.md`). The gate and the
tests use kind and kubectl only if their sha256 is the pin of this OS in
`spikes/containment/pins.json`. Each new huntable namespace needs its own controller, granter and
CCHIA Role and RoleBinding.

#### The cluster demo

[`examples/cluster_session_demo.md`](../examples/cluster_session_demo.md) shows the control plane
at work on `kind-bladerunner`, in the six steps of phase M1-C: the cluster with Calico, the
`bladerunner-system` deployment, an `observe` session on the benign test agent (`benign-agent` in
`agents`), the session's RoleBinding and Role and the ephemeral sensor container, the close after
which `kubectl` answers `No resources found` for the session's RoleBinding, and the
emergency-shutdown runbook run as written (then the control plane is scaled back up).
`python scripts/cluster_demo.py` runs the document's blocks as written, in one bash (Git Bash on
Windows, bash on Linux and WSL), prints each step's commands and output, and exits non-zero at the
first failure, after aborting its session and scaling the control plane back up if needed. An
existing cluster is kept; without one, step 1 creates it with `deploy/kind/up.sh`. `--deploy` runs
`deploy/kind/up.sh` first, `--recreate` deletes the cluster and creates it from scratch (nothing
is deleted without it), and `--output <file>` also saves the output. With `--require-integration`
the gate's `demo` row runs it with `--require-cluster` (exit 3, NOT RUN, without a reachable
cluster, which fails the gate). The demo opens one session in `agents` (M1 hunts one session per
namespace at a time; it waits for the others to go). A pod holds one sensor at a time and an
ephemeral container is never removed (it stops after its 4-hour lifetime), so the demo first
recreates `benign-agent` from the manifest `deploy/kind/up.sh` rendered, and starts from a pod with
no sensor (`examples/cluster_session_demo.md`).

Operators reach the controller with the standard-library command shipped in the image:
`kubectl exec -n bladerunner-system deploy/bladerunner-controller -c controller -- bladerunner-ctl status`.
It also opens, closes, aborts and extends hunt sessions and lists, shows and approves the
engine's proposals (`hunt start|status|abort|close|extend`, `proposals
list|show|submit-approval`); see [the operator guide](operators.md#the-operators-command-bladerunner-ctl).
The controller relays each command to the engine, which checks it and verifies every signature
itself. The `bladerunner approve` CLI (typer) runs on the operator's workstation, not in the
image. To stop Bladerunner at once, follow the
[emergency-shutdown runbook](runbooks/emergency-shutdown.md): `kubectl` and `bash` only.

## Build & push

```bash
docker build -t ghcr.io/camara-chilena-inteligencia-artificial/bladerunner-project:0.1.0 .
docker push ghcr.io/camara-chilena-inteligencia-artificial/bladerunner-project:0.1.0
```

Automated in `.github/workflows/release.yml`.

## Production security

1. The v0.1 watcher runs in `observe` only (`enforce` is disabled). Once containment goes through the policy engine, never enable it without staging first.
2. Non-root container, read-only filesystem.
3. Rotate secrets.
4. Ship logs to an external system.
5. Isolate Bladerunner from the agents it watches.
6. Back up `models/` and `data/processed/`.
