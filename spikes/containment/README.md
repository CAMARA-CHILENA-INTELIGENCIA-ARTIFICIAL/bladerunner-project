# Containment spike (TASK-025)

Measures whether the M1 containment rungs hold on a real cluster before
ADR-013 fixes them: Deployment/ReplicaSet recreation, HPA, Flux reverting a
`NetworkPolicy`, `SIGSTOP` from an ephemeral container (agent as PID 1 or
with `shareProcessNamespace`), node-level freeze, liveness probes, and
`NetworkPolicy` union / established connections. This directory holds the
cluster, the pins, the benign test agent's workloads, the harness, the runner
and the measurement cases (B5 to B10).

**Results:** [`RESULTS.md`](RESULTS.md) summarizes the measurements of
2026-12-10, case by case, with the verdicts and the answers ADR-013 relies
on; the full tables and raw records are in `results/`.

Everything here is a spike: it is not part of the BladeRunner runtime and adds
no runtime dependency. Bash for the cluster lifecycle (WSL2, Linux, CI),
Python standard library for everything with logic.

## Layout

| Path | What |
|---|---|
| `pins.json` | sha256 of the vendored manifests, image digests, download URLs + sha256 of kind, kubectl and flux |
| `cluster/vendor/` | Upstream manifests byte for byte (`-text` in `.gitattributes`) |
| `cluster/kind.yaml` | `br-spike`: 1 control-plane + 2 workers, `disableDefaultCNI`, `podSubnet: 192.168.0.0/16`, node by digest |
| `cluster/kustomization.yaml` | Calico + metrics-server (`--kubelet-insecure-tls`) + Flux + registry, every image rewritten to its digest |
| `cluster/registry.yaml` | In-cluster `registry:3` (Flux `OCIRepository` source, populated with `flux push artifact`) |
| `guard.py` | Context guard (D4): isolated kubeconfig from `kind get kubeconfig`, only `kind-br-spike` / `kind-bladerunner` |
| `tools.sh`, `lib.sh`, `up.sh`, `down.sh` | Pinned-tool resolver (an unpinned or empty KIND/KUBECTL means the pinned download), guard, cluster lifecycle |
| `load_agent.sh` | Reproducible build of the test agent, `kind load`, digest check on every node |
| `sanity.sh` | Bring-up evidence and the deny-all `NetworkPolicy` sanity check |
| `workloads.py` | Agent Deployments per variant (A: PID 1, B: `shareProcessNamespace`) and probe (none, exec, httpGet, tcpSocket; period 5, failure 3, timeout 1), sink, `agents` namespace with PSA restricted |
| `harness.py` | Result record schema, min/median/max aggregation, verdict (`holds`, `holds_with_step`, `inconclusive` when the trigger failed and nothing was undone, `does_not_hold`), Markdown table |
| `run_spike.py` | Runner: one record per repetition (`harness` fields + verdict + extra `t_*` times + observations), `results/<date>-<host>.json` and `.md` (host label `local-kind`), runs per case and reproducibility across runs, shortened windows and NOT MEASURED declared |
| `measure.sh` | `bash measure.sh <case> [--reps N] [--date D] [--fresh]`: pinned kubectl, guarded kubeconfig, then `run_spike.py`. `--only variant/probe[,...] --replace-run N` re-runs those subcases and replaces their records in run N (listed in `runs[].replaced`); `--notes-only` refreshes the notes and variant labels from the case without the cluster |
| `cases/deployment.py` | B5: quarantine label vs rollout restart, scale 2 -> 1 and drain; extra steps paused, `pod-deletion-cost`, out of the selector |
| `cases/hpa.py`, `workloads/hpa.yaml` | B6: NotReady pod chosen on HPA scale-down (steps `pod-deletion-cost`, `selectPolicy: Disabled`, min = max), HPA restoring `scale --replicas=1`, and `replicas=0` for 600 s |
| `cases/netpol.py` | B10: deny-all latency (100 ms new-connection probe), established TCP same node / cross node, union with a permissive app policy (steps Calico `Deny` with `order`, `ClusterNetworkPolicy` Admin tier), kubelet probes under isolation |
| `cases/gitops.py`, `gitops/` | B7: Flux reverting an edited or deleted app `NetworkPolicy` (interval 30s and 1m), an own policy outside the artifact, steps `flux suspend`, `kustomize.toolkit.fluxcd.io/reconcile: disabled` on the in-cluster object, parent Kustomization reverting `spec.suspend` and suspending that root; source = `OCIRepository` on the in-cluster registry, pinned by digest, pushed with `flux push artifact --reproducible` (`gitops/app`, `gitops/root`) |
| `cases/suspend_sigstop.py` | B8: `SIGSTOP` from a restricted ephemeral container with the agent's UID, variant A (`targetContainerName`, agent PID 1) and B (`shareProcessNamespace`) x probe; `SIGCONT` from another process with the same UID |
| `cases/suspend_freeze.py` | B9: `cgroup.freeze` and `ctr tasks pause` of the agent container from the kind node (`docker exec` into `br-spike-*` only) x probe; `SIGCONT` from the agent's UID; CRI `StopContainer` on a frozen container |
| `results/` | Saved command output and the measurement results |

The test agent image is `deploy/images/test-agent/` (distroless, non-root, no
shell, stdlib only, fake credentials `FAKE-...`). It is shared with TASK-014.

## Run (WSL2 or Linux, Docker running)

```bash
bash spikes/containment/up.sh       # verify pins, create br-spike, install, wait
bash spikes/containment/sanity.sh   # load the agent, evidence to results/
bash spikes/containment/measure.sh deployment   # or hpa, netpol, gitops, suspend_sigstop, suspend_freeze; run twice to check reproducibility
bash spikes/containment/down.sh     # delete br-spike
python3 scripts/k8s_pins.py spikes/containment/pins.json   # pins only
```

`lib.sh` uses `.tools/linux/kind` and the `kubectl` on `PATH` when their
sha256 matches `pins.json`; otherwise it downloads the pinned release into a
temporary directory and checks it. No script reads or writes `~/.kube/config`:
kind writes its bootstrap kubeconfig to a temporary directory and every later
call uses the guarded, isolated one.

## Pinned versions

| Component | Version | Pin |
|---|---|---|
| kind | v0.33.0 | linux `aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d`, windows `4b22adaa135368c5a465d56bbd8e520cbea87272a06ca00b6078e7b81515c9fc` |
| kindest/node | v1.37.0 | `sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5` |
| kubectl | v1.36.1 | linux `629d3f410e09bf49b64ae7079f7f0bda1191efed311f7d37fdbab0ad5b0ec2b7` |
| Calico `manifests/calico.yaml` | v3.33.1 | `3368e62807b949438842e31f46c9b6df741731b4c755d0a622dd062b2cb20495` |
| quay.io/calico/calico | v3.33.1 | `sha256:fc7c26a079896ada2bea3b0bd7732430e0b095a9af726ed2150fe0894d748d4b` |
| quay.io/calico/node | v3.33.1 | `sha256:1820b229f4aa6192bd2fc73930fcebd724387e6b8ff944c45061e81529bbd337` |
| quay.io/calico/third-party-cni-plugins | v3.33.1 | `sha256:3e1f07559df83c36cc3ff6db7d288e8893893ea9517434d5d9cf1e326737b6f3` |
| metrics-server `components.yaml` | v0.9.1 | `3c7f57cdbee0f57fb0259a150e8f6d6cb4f29d72d1aa5dce8803151dd6d4c2a1` |
| registry.k8s.io/metrics-server/metrics-server | v0.9.1 | `sha256:9b0ba1926e1d3089673f45461c3c1416109dea33b3ba3434048defd380df329b` |
| flux CLI | v2.10.1 | linux tgz `967365ff84aabc97871827ff33713ef0c09f62dd83c18759e3a5e39adcea9285`, windows zip `acb91b95222166bf0f2f62f81ea0bbbe7f271732700f5db164de306dd4efbdf3` |
| `flux install --export` (source + kustomize, `--network-policy=false`) | v2.10.1 | `b7c5412f5771852e7b2e8b5282b154b743ff82e37d1470266b90dccbe3acf8e3` (deterministic: two exports, same hash) |
| ghcr.io/fluxcd/source-controller | v1.10.2 | `sha256:1405a9e460833df9aff920664243c0df271f42be05e0bf38db31d2b7e9ebbaab` |
| ghcr.io/fluxcd/kustomize-controller | v1.10.2 | `sha256:e122808057ef0f6a3cb7fbd8e256b5a528d8a59f41d237f2d6664f54481c26d9` |
| registry (CNCF Distribution) | 3 | `sha256:66d78699d82f4e3d727920a71d4eea2fca96629a9179a92e3e5374c93283fdf5` |
| gcr.io/distroless/python3-debian13:nonroot | Python 3.13.5 | `sha256:ea9e345788506e3b546f48ac256f461ab4c98bd08360878ae27fb1ec500304f0` |

The Calico `manifests/calico.yaml` hash was cross-checked once, at planning time, against the copy inside `release-v3.33.1.tgz` listed in that release's `SHA256SUMS` (see the M1-C design, D2).

Image digests are the multi-arch index digests (`docker buildx imagetools
inspect`). Licenses: Apache-2.0 for all of the above; distroless images carry
the Debian package licenses.

## Test agent image in kind

The image is built as an OCI archive with `SOURCE_DATE_EPOCH=0` and
`rewrite-timestamp=true`; two `--no-cache` builds give the same manifest
digest (`results/stability.txt`). Plan A (`kind load docker-image`) keeps that
digest as the containerd target on every node, but kind imports with `ctr
import`, so the CRI lists only `import-<date>@sha256:...` repo digests and a
pod referencing `docker.io/bladerunner/test-agent@sha256:<digest>` with
`imagePullPolicy: Never` fails with `ErrImageNeverPull`. Plan B
(`kind load image-archive`) imports the same way and does not change that.
`load_agent.sh` therefore checks the target digest on every node first and only
then adds the digest reference for that same target (`ctr images tag`), and
checks that `crictl inspecti` lists it. See `results/agent-image.txt`.
