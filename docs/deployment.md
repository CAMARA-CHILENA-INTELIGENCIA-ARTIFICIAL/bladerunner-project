# Deployment

## Modes

- Local (dev)
- Docker Compose
- Kubernetes
- Cloud
- On-premise

## Local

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

What runs, all from one image, `bladerunner` (`deploy/images/bladerunner/Dockerfile`, pinned in
`deploy/pins.json`):

| Deployment | Containers | ServiceAccount and token | Keys |
|---|---|---|---|
| `bladerunner-controller` (1 replica, `Recreate`) | `controller` (sessions, sensors, evidence, CLI socket) and `engine` (policy engine, signature verifier) | `bladerunner-controller`; the token is projected into the `controller` container only | the `engine` mounts `K_act`, `K_grant` and the immutable `bladerunner-signer` ConfigMap; the `controller` mounts none |
| `bladerunner-granter` | `granter` | `bladerunner-granter`: creates and deletes session RoleBindings, binds only the two session roles | `K_grant` |
| `bladerunner-actuator` | `actuator` | `bladerunner-actuator`: nothing at rest | `K_act` |

There is no inference ServiceAccount. At rest the controller only reads (`get`, `list`, `watch`)
pods, deployments, replicasets, statefulsets and rolebindings in each huntable namespace. A
session gets its permissions through a RoleBinding to `bladerunner-session-observe` or
`bladerunner-session-contain` that the granter creates and deletes; two
`ValidatingAdmissionPolicy` objects limit the shape of those bindings and what the sensor attach
may add to a pod. A `NetworkPolicy` admits only the controller pod to the granter and the
actuator. Each process reads one JSON file (`--config`) and fails closed on anything missing.

```bash
# 1. The image (from the repository root), then load it into the cluster.
docker build -f deploy/images/bladerunner/Dockerfile -t bladerunner:0.1.0 .
# 2. The namespace, roles, policies, config and Deployments.
kubectl apply -k deploy/k8s/bladerunner-system
# 3. Out of band: the policy and the two capability keys (never committed; see
#    secrets.example.yaml for the shape).
kubectl -n bladerunner-system create configmap bladerunner-policy \
  --from-file=policies/policy.json --from-file=policies/namespaces.json \
  --from-file=policies/thresholds.json --from-file=policies/allowed_signers \
  --from-file=policies/schema/policy.schema.json \
  --from-file=policies/schema/namespaces.schema.json \
  --from-file=policies/schema/thresholds.schema.json
kubectl -n bladerunner-system create secret generic bladerunner-k-act --from-file=k_act=<key file>
kubectl -n bladerunner-system create secret generic bladerunner-k-grant --from-file=k_grant=<key file>
```

The manifests reference the image by the digest of the build recorded in the c4a1 report; a new
build has a new digest, which the cluster script of the integration tests (batch c4a2) writes
into the manifests. The sensor image digest in `vap-sensor-attach.yaml` is a placeholder until
TASK-014. Each new huntable namespace needs its own controller and granter Role and RoleBinding.
Operators reach the controller with
`kubectl exec -n bladerunner-system deploy/bladerunner-controller -c controller -- bladerunner <cmd>`
(the commands come with TASK-024's CLI work).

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
