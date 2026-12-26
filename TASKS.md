# TASKS.md — Bladerunner live backlog

> **Instructions for the AI agent:** this is your backlog. At the start of
> each session, find the **"Current task"** section and work on it. When
> you finish it, move it to **"Completed"** and promote the next one from
> **"Pending"** to **"Current task"**.
>
> Format for each task:
> ```
> ### [TASK-NNN] Short title
> - **Type:** feature | bugfix | docs | refactor | test | chore | security
> - **Milestone:** M1 | M2 | M3 (see `docs/roadmap.md`)
> - **Priority:** high | medium | low
> - **Effort:** S (hours) | M (days) | L (weeks)
> - **Depends on:** [TASK-XXX] (optional)
> - **Description:** what needs to be done.
> - **Acceptance criteria:** a verifiable list.
> - **Documents to update:** CHANGELOG.md, docs/X.md, etc.
> ```

---

## Current task

> The sensor and detector debt that M1 left goes before the task named here (see M2-A below).

### [TASK-037] Tie an observed process to its container by its cgroup
- **Type:** feature
- **Milestone:** M2 (Phase 2 — hunter and containment)
- **Priority:** medium
- **Effort:** M
- **Depends on:** TASK-016, TASK-023
- **Description:** the sensor of a pod sees the processes of every container in it, ours
  included. What it reads of a process (argv, uid, name) can be copied by the suspect, so it
  cannot tell our pod stopper from a process that imitates it. After a suspension the credentials
  detector therefore finds an incomplete argv and says "no evidence". The container id in the
  process's cgroup, checked against the id that the API gives for our ephemeral container, would
  tell them apart.
- **Acceptance criteria:**
  - [ ] Measured on kind before the design: what the sensor can read of another container's
        cgroup, and whether the suspect can make it show another container's id.
  - [ ] The sensor sends the container id in the `exec` event, and the normalizer treats it as
        hostile data.
  - [ ] The engine records the container id of the ephemeral containers it adds, as the API gives
        it. An `exec` can be read before the engine knows the id: that order is handled, and an id
        that is missing or does not match exempts nothing.
  - [ ] On kind, the stopper no longer costs the credentials detector its verdict, and a process
        of the agent that copies the stopper's argv, uid and name still counts as the agent's.
- **Documents to update:** `CHANGELOG.md`, `docs/architecture.md`, `SECURITY.md`.

---

## Pending (ordered by priority)

> ADR-007 was accepted on 2026-11-13, so the hunt track is the backlog.
> Task IDs in this file are canonical. The Spanish technical specification
> (v2) uses provisional IDs TASK-002 to TASK-012; they map to TASK-011 to
> TASK-021 here, in the same order.
>
> **M1 — "working tool"** means: Phase 1 complete on kind or k3d, plus two
> arena scenarios detected by deterministic detectors and contained with
> rungs 1–2, with sealed evidence and signed approval available. No trained
> model and no GPU are needed for M1.

### M2 — Phase 2: hunter and containment

> M2 is done in four parts, in this order:
>
> | Part | Content | Tasks |
> |---|---|---|
> | M2-A | Sensor and detector debt, container identity, repeated verification | TASK-037 (current), TASK-036, TASK-040 |
> | M2-B | Full arena and the new detectors | TASK-021, TASK-035 |
> | M2-C | Rungs 3–4, the node agent, tripwires, evidence off the node, notices | TASK-018, TASK-039, TASK-001, TASK-019, TASK-020, TASK-031, TASK-032 |
> | M2-D | The model: inference, dataset, fine-tuning, signed weights | TASK-017, TASK-028, TASK-029, TASK-030 |
>
> Only M2-D needs the project's GPU compute. TASK-038 is debt with no part yet.

### M2-A — sensor and containment debt

The sensor and detector debt that M1 left is fixed first, before TASK-037, with an entry in
`CHANGELOG.md` for each fix.

### [TASK-036] Repeat the verification of a containment within its deadline
- **Type:** feature
- **Milestone:** M2 (Phase 2 — hunter and containment)
- **Priority:** medium
- **Effort:** S
- **Depends on:** TASK-016
- **Description:** the engine can verify a containment again, but the product does it once: a
  single failed reading leaves the session in `verifying` until its deadline aborts it, and a
  containment there cannot be released by signature (D14).
- **Acceptance criteria:**
  - [ ] A verification with no verdict for a reading that failed is repeated until the deadline.
  - [ ] An ADR decides whether a person may release by signature from `verifying`.
- **Documents to update:** `CHANGELOG.md`, `SECURITY.md`, `docs/operators.md`.

### [TASK-040] Rung 2 never says `held` for a pod in the node's network
- **Type:** security
- **Milestone:** M2 (Phase 2 — hunter and containment)
- **Priority:** medium
- **Effort:** S
- **Depends on:** TASK-016
- **Description:** the check of an isolation reads the API's objects (the policy and the labels), not
  the traffic. A `NetworkPolicy` may not isolate a pod with `hostNetwork: true`, yet rung 2 would
  answer `held` for it. The target itself cannot be such a pod, since the sensor is refused there; a
  replica or a replacement made from a changed template can, where Pod Security does not refuse it.
  Found by reading the code, not measured.
- **Acceptance criteria:**
  - [ ] Measured on kind with Calico: whether the quarantine policy isolates a pod in the node's
        network.
  - [ ] A replica or a replacement in the node's network is never `held`: the verdict and the
        evidence name it.
  - [ ] Unit tests for the target's replicas and for its replacement.
- **Documents to update:** `CHANGELOG.md`, `SECURITY.md`, `docs/operators.md`.

### M2-B — full arena and new detectors

TASK-035 needs the full arena, and ends before TASK-029 starts.

### [TASK-021] Full arena: three simulated agents and eight scenarios
- **Type:** feature
- **Milestone:** M2 (Phase 2 — hunter and containment)
- **Priority:** medium
- **Effort:** L
- **Depends on:** TASK-027
- **Description:** extend the minimal arena (TASK-027) to the full catalog:
  three simulated agents (own scripted agent, a LangGraph service, a coding
  agent) driven by a mock model, and the eight scripted behaviors
  (credential used out of pattern, RBAC escalation, exfiltration,
  persistence, anomalous API spend, sensor evasion, text aimed at the
  hunter, destructive action with an inherited credential).
- **Acceptance criteria:**
  - [ ] Arena without internet access and with fake credentials only.
  - [ ] Each scenario is deterministic: same script, same infrastructure
        footprint, known correct outcome.
  - [ ] 8 of 8 behaviors runnable on each agent type where applicable.
  - [ ] Coding-agent scenarios use an open alternative (OpenHands) unless
        the terms of use of the proprietary agent have been reviewed.
- **Documents to update:** `CHANGELOG.md`, `docs/training.md`.

### [TASK-035] Deterministic detectors for the remaining six behaviors
- **Type:** feature
- **Milestone:** M2 (Phase 2 — hunter and containment)
- **Priority:** high
- **Effort:** L
- **Depends on:** TASK-021, TASK-026
- **Description:** TASK-026 covers two of the eight behaviors of the catalog (ADR-007) in M1:
  a credential used out of pattern and a destructive action with an inherited credential. This
  task covers the other six, so that the hunter is measured against a baseline for every class.
  The criterion was TASK-026's.
- **Acceptance criteria:**
  - [ ] One detector for each: RBAC escalation, exfiltration, persistence, anomalous API spend,
        sensor evasion and text aimed at the hunter.
  - [ ] Each verdict cites evidence present in the manifest, and missing sensor data yields
        "no evidence", never "clean".
  - [ ] Precision, recall and false positives per scenario are reported from the full arena
        (TASK-021) and stored with the baseline.
  - [ ] All six are done before TASK-029 starts.
- **Documents to update:** `CHANGELOG.md`, `docs/architecture.md`, `SECURITY.md`.

### M2-C — rungs 3–4 and the node agent

TASK-019 needs the network sensor (TASK-001).

### [TASK-018] Rung 3–4 actuators (revoke, terminate)
- **Type:** security
- **Milestone:** M2 (Phase 2 — hunter and containment)
- **Priority:** medium
- **Effort:** L
- **Depends on:** TASK-015, TASK-016, TASK-026
- **Description:** irreversible containment, executed only with a verified
  signature: revoke credentials and access, then terminate.
- **Acceptance criteria:**
  - [ ] Revoke covers Secrets, RoleBindings, workload identity and scaling
        to zero, using the CCHIA credential inventory.
  - [ ] Terminate requires the managed workload to be at zero replicas.
  - [ ] Requires corroboration by a deterministic or ML detector.
  - [ ] Executes exactly the signed action on the signed UID.
  - [ ] Revocation of credentials that live outside the cluster (cloud
        IAM, third-party API tokens) is reported as *not covered* in the
        action result and in the docs, never as done.
  - [ ] Integration tests on kind or k3d.
- **Documents to update:** `CHANGELOG.md`, `docs/architecture.md`.

### [TASK-039] Release a containment by signature from `verifying`
- **Type:** security
- **Milestone:** M2 (Phase 2 — hunter and containment)
- **Priority:** medium
- **Effort:** M
- **Depends on:** TASK-016, TASK-036
- **Description:** a containment without a verdict stays in `verifying`, where nothing is signed: it
  ends by an abort or its deadline, and an administrator undoes it with the runbook. Let a person
  release it by signature, designed together with rungs 3–4 (TASK-018). Conditional on what the ADR
  of TASK-036 decides: if a person may not release from `verifying`, this task is not done.
- **Acceptance criteria:**
  - [ ] An ADR amends the ones that say nothing is signed in `verifying`.
  - [ ] After a release that failed or was partial, the engine keeps watching the containment that
        is left.
  - [ ] `hunt close` refuses a containment that was never verified: it cannot be closed as one that
        held.
  - [ ] The TTL has a cap: a pending or failed release does not keep the session open without limit,
        and the evidence says when the cap is reached.
  - [ ] Integration tests on kind or k3d.
- **Documents to update:** `CHANGELOG.md`, `docs/decisions.md`, `docs/architecture.md`,
  `docs/operators.md`, `SECURITY.md`.

### [TASK-001] Network sensor (network_sensor.py)
- **Type:** feature
- **Milestone:** M2 (Phase 2 — hunter and containment)
- **Priority:** medium
- **Effort:** M
- **Depends on:** —
- **Description:** create `src/bladerunner/sensors/network_sensor.py` to
  monitor a process's outbound network connections and emit `Event`s with
  visited domains/IPs, ports, and traffic volume. It later feeds the
  per-session node agent (TASK-019).
- **Acceptance criteria:**
  - [ ] File created at the correct path.
  - [ ] Inherits from `BaseSensor`.
  - [ ] Has `name = "network_sensor"`.
  - [ ] Emits events with `kind=EventKind.NETWORK`.
  - [ ] Unit test in `tests/test_network_sensor.py` with at least 3 cases.
  - [ ] Registered in the `watch` command of `cli.py` as a `--network` option.
  - [ ] Documented in `docs/architecture.md`.
- **Documents to update:** `CHANGELOG.md`, `docs/architecture.md`, `TASKS.md`.

### [TASK-019] Per-session node agent for network visibility
- **Type:** feature
- **Milestone:** M2 (Phase 2 — hunter and containment)
- **Priority:** medium
- **Effort:** M
- **Depends on:** TASK-001, TASK-014
- **Description:** privileged pod pinned to the target's node, created when
  the session opens and removed when it closes, feeding the network sensor. Its signed image needs
  the image half of TASK-030 (images built in CI, signed and referenced by digest), which can be
  done earlier; TASK-030 stays in M2-D.
- **Acceptance criteria:**
  - [ ] Not a permanent DaemonSet; exists only during the session.
  - [ ] Minimal signed image, no shell, no egress.
  - [ ] Removal verified when the session closes or aborts.
- **Documents to update:** `CHANGELOG.md`, `docs/deployment.md`.

### [TASK-020] Tripwires: honeytokens and trigger webhook
- **Type:** feature
- **Milestone:** M2 (Phase 2 — hunter and containment)
- **Priority:** low
- **Effort:** M
- **Depends on:** TASK-011
- **Description:** honeytokens and an authenticated webhook that open
  hunting sessions.
- **Acceptance criteria:**
  - [ ] A tripwire only opens sessions in `observe`.
  - [ ] The trigger source is recorded in `session.json`.
  - [ ] Tests for honeytoken use and webhook authentication.
- **Documents to update:** `CHANGELOG.md`, `docs/architecture.md`.

### [TASK-031] Off-node evidence store with immutability and retention
- **Type:** feature
- **Milestone:** M2 (Phase 2 — hunter and containment)
- **Priority:** medium
- **Effort:** M
- **Depends on:** TASK-012
- **Description:** ship evidence off the node as it is produced, to an
  object store with retention lock. Retention and redaction are adopter
  configuration; the project ships conservative defaults.
- **Acceptance criteria:**
  - [ ] Evidence survives the deletion of the target pod and of the node
        agent.
  - [ ] Retention period and redaction rules are configuration, with
        minimal-retention defaults.
  - [ ] Defaults are confirmed against the legal review before release.
- **Documents to update:** `CHANGELOG.md`, `docs/deployment.md`.

### [TASK-032] Operator notifications and post-incident review
- **Type:** feature
- **Milestone:** M2 (Phase 2 — hunter and containment)
- **Priority:** low
- **Effort:** S
- **Depends on:** TASK-016
- **Description:** immediate notice to the operator when rungs 1–2 are
  applied by policy, and a post-incident review record for every session
  that reaches rung 2 or higher.
- **Done in TASK-016:** the notice in the cluster (`operator_notice`: the engine's log, the evidence
  and `hunt status`), and the record of one that failed. What is missing is the channel outside the
  cluster: `Operations(notice=...)` is its hook for actions, and `PolicyEngine(on_lost=...)` for losses.
- **Acceptance criteria:**
  - [ ] Notice sent on every automatic rung 1–2 action; a failed notice is
        recorded as evidence.
  - [ ] Review template that includes the workload owner.
  - [ ] Governance indicators are computed from the manifests: rejected
        proposals, confirmed false positives, time from trigger to
        containment, sessions closed by TTL without findings.
- **Documents to update:** `CHANGELOG.md`, `docs/architecture.md`.

### M2-D — the model

Needs the project's GPU compute.

### [TASK-017] Inference service and hunter JSON contract
- **Type:** feature
- **Milestone:** M2 (Phase 2 — hunter and containment)
- **Priority:** medium
- **Effort:** L
- **Depends on:** TASK-012, TASK-023
- **Description:** in-cluster inference service that scales to zero and
  strict validation of the hunter's JSON output. It consumes the typed
  evidence windows produced by the normalizer (TASK-023).
- **Acceptance criteria:**
  - [ ] Outputs with missing or out-of-domain fields are discarded.
  - [ ] `evidence_refs` must exist in the manifest.
  - [ ] Only the controller can reach the service (`NetworkPolicy`), with
        no egress.
  - [ ] Server choice (vLLM or Ollama) recorded with its benchmark.
- **Documents to update:** `CHANGELOG.md`, `docs/architecture.md`,
  `docs/decisions.md`.

### [TASK-028] Dataset capture and labeling from the arena
- **Type:** feature
- **Milestone:** M2 (Phase 2 — hunter and containment)
- **Priority:** medium
- **Effort:** M
- **Depends on:** TASK-021
- **Description:** capture evidence windows from arena runs and label them
  with the truth of the script: classification, correct rung and the
  evidence that justifies it.
- **Acceptance criteria:**
  - [ ] Split into train, validation and test by scenario family, not by
        window.
  - [ ] An adversarial injection set that is never used for training
        (reusing AgentDojo cases).
  - [ ] Benign cases dominate the dataset.
  - [ ] `rationale` is generated from script templates, not by a model.
  - [ ] Every dataset version is pinned by hash.
- **Documents to update:** `CHANGELOG.md`, `docs/data.md`,
  `docs/training.md`.

### [TASK-029] Hunter fine-tuning (QLoRA), acceptance gates and model card
- **Type:** feature
- **Milestone:** M2 (Phase 2 — hunter and containment)
- **Priority:** medium
- **Effort:** L
- **Depends on:** TASK-017, TASK-026, TASK-028, TASK-035
- **Description:** supervised QLoRA fine-tuning of an open-weights 7–8B
  base, chosen by benchmark, and the acceptance gates a version must pass
  before publication. Requires the project's GPU compute.
- **Acceptance criteria:**
  - [ ] Evaluation protocol reviewed by the academic reviewer before the
        first training run.
  - [ ] Gates implemented: valid outputs, precision/recall per class, false
        positives on benign, injection robustness, calibration, arena
        replay, no regression.
  - [ ] Results reported against the deterministic baseline (TASK-026).
  - [ ] Thresholds fixed after the first evaluation round and recorded in
        an ADR.
  - [ ] Model card with base version, dataset hash and metrics.
- **Documents to update:** `CHANGELOG.md`, `docs/training.md`,
  `docs/decisions.md`.

### [TASK-030] Supply chain: signed images and weights
- **Type:** security
- **Milestone:** M2 (Phase 2 — hunter and containment)
- **Priority:** medium
- **Effort:** M
- **Depends on:** TASK-024
- **Description:** sign and verify what Bladerunner runs: container images
  and model weights.
- **Acceptance criteria:**
  - [ ] Images are built in CI, signed and referenced by digest.
  - [ ] Weights and adapters are hashed and signed; the controller refuses
        to serve unsigned or mismatching weights.
  - [ ] Image, weights and policy versions are recorded in `session.json`.
- **Documents to update:** `CHANGELOG.md`, `docs/deployment.md`,
  `SECURITY.md`.

### M2 — no part yet

Known debt, accepted and declared.

### [TASK-038] Key shapes that the sensor does not omit
- **Type:** security
- **Milestone:** M2 (Phase 2 — hunter and containment)
- **Priority:** low
- **Effort:** M
- **Depends on:** TASK-014, TASK-023
- **Description:** the pod sensor omits secrets before it writes, because its log stays on the node.
  Some shapes are left out as known debt, most of them hard to tell from ordinary text: a loose
  `Basic S` with no header in the same argv item; `https://S/x@h`, which reads as a path with an `@`; `http://bob:1234/S@h`, which reads as
  `host:port/path@`; and the rest of `sh -c "DB_PASSWORD=one two"`, which the sensor leaves in the
  node's log and the controller omits from the evidence, as it does with `Bearer` and its value in two
  argv items and with `Bearer "S"` with no header. It does not block the end of M2.
- **Acceptance criteria:**
  - [ ] Each of these shapes is omitted by the sensor and by the controller, or `SECURITY.md`
        says that it is not and why.
  - [ ] Ordinary text that looks like them (`host:port/path@x`, a path with an `@`, the word "Basic")
        is kept, with a test for each.
  - [ ] An omission never turns a verdict into `not_detected`.
  - [ ] Every new regular expression has a linear-time test with hostile text.
- **Documents to update:** `CHANGELOG.md`, `SECURITY.md`.

### M3 — Phase 3: validation and release

### [TASK-033] Phase 3: auditor package, Spanish documentation and release
- **Type:** docs
- **Milestone:** M3 (Phase 3 — validation and release)
- **Priority:** medium
- **Effort:** M
- **Depends on:** TASK-018, TASK-029
- **Description:** what the project hands over at the end: progress
  documentation for the auditor, installation, operation and audit guides
  in Spanish, the published version and the model with its card.
- **Acceptance criteria:**
  - [ ] Phase report delivered to the Security and Governance commission.
  - [ ] Evaluation protocol reviewed at closing by the academic reviewer.
  - [ ] Red-team findings triaged; none open at critical severity.
  - [ ] Installation, operation and audit guides in Spanish.
  - [ ] Documented limits of v1: Kubernetes only, external credential
        revocation not covered, overt (not stealthy) hunting.
- **Documents to update:** `CHANGELOG.md`, `README.md`, `docs/`.

### Cross-cutting

### [TASK-008] Test coverage >80%
- **Type:** test
- **Milestone:** v0.2
- **Priority:** high
- **Effort:** M
- **Depends on:** —
- **Description:** add the missing tests to reach the target coverage
  defined in `docs/testing.md`.
- **Acceptance criteria:**
  - [ ] `pytest --cov=src/bladerunner` reports >80% overall.
  - [ ] `core/` >90%, `detectors/` >85%, `sensors/` >80%.
  - [ ] CI blocks PRs that lower coverage.
- **Documents to update:** `CHANGELOG.md`.

### [TASK-010] Internal security audit
- **Type:** security
- **Milestone:** v0.2
- **Priority:** high
- **Effort:** M
- **Depends on:** —
- **Description:** review every command-execution point (`subprocess`,
  `os.system`) and ensure there is no possible injection.
- **Acceptance criteria:**
  - [ ] List of execution points in `docs/security_review.md`.
  - [ ] All of them use list-style arguments, not strings.
  - [ ] No `shell=True` without explicit justification.
  - [ ] Add a regression test for each critical point.
- **Documents to update:** `docs/security_review.md` (new), `CHANGELOG.md`.

### Deferred (host-level v0.1 backlog)

### [TASK-004] Complete REST API
> Deferred: host-level v0.1 backlog, not on the path to M1–M3.

- **Type:** feature
- **Milestone:** v0.2
- **Priority:** medium
- **Effort:** M
- **Depends on:** TASK-003
- **Description:** extend `src/bladerunner/api/main.py` with endpoints:
  `GET /events`, `GET /verdicts`, `GET /actions`, `GET /stats`,
  `POST /agents/{id}/kill`, `POST /agents/{id}/isolate`.
- **Acceptance criteria:**
  - [ ] Endpoints implemented with Pydantic models.
  - [ ] Automatic documentation at `/docs`.
  - [ ] Integration tests with TestClient.
  - [ ] Update `docs/api_reference.md`.
- **Documents to update:** `CHANGELOG.md`, `docs/api_reference.md`.

### [TASK-005] ML detector — Random Forest
> Deferred: host-level v0.1 backlog, not on the path to M1–M3.

- **Type:** feature
- **Milestone:** v0.3
- **Priority:** medium
- **Effort:** L
- **Depends on:** —
- **Description:** implement `src/bladerunner/detectors/ml.py` with a
  `RandomForestDetector` that loads a trained model and evaluates events.
- **Acceptance criteria:**
  - [ ] `RandomForestDetector(BaseDetector)` class.
  - [ ] Loads the model in `__init__`, not in `evaluate`.
  - [ ] Unit test with a dummy model.
  - [ ] Script `scripts/train_baseline.py` that trains on NSL-KDD.
  - [ ] Documented in `docs/training.md`.
- **Documents to update:** `CHANGELOG.md`, `docs/training.md`.

### [TASK-006] Minimal web dashboard (HTMX)
> Deferred: host-level v0.1 backlog, not on the path to M1–M3.

- **Type:** feature
- **Milestone:** v0.2
- **Priority:** low
- **Effort:** M
- **Depends on:** TASK-004
- **Description:** create a simple web dashboard with HTMX + Jinja2 showing
  events, verdicts, and actions in real time.
- **Acceptance criteria:**
  - [ ] `/dashboard` route in FastAPI.
  - [ ] Auto-refreshing table every 5s.
  - [ ] No heavy JS dependencies.
- **Documents to update:** `CHANGELOG.md`, `README.md`.

### [TASK-009] Advanced examples documentation
> Deferred: host-level v0.1 backlog, not on the path to M1–M3.

- **Type:** docs
- **Milestone:** v0.2
- **Priority:** low
- **Effort:** S
- **Depends on:** —
- **Description:** add `examples/` with real-world use cases: monitoring a
  Discord bot, containing a scraping script, monitoring an LLM agent with
  LangChain.
- **Acceptance criteria:**
  - [ ] 3 working examples in `examples/`.
  - [ ] Each one with its own README.
  - [ ] Documented in `README.md`.
- **Documents to update:** `README.md`, `CHANGELOG.md`.

---

## Completed

### [TASK-016] Rung 1–2 actuators (suspend, isolate network)
> Completed on 2026-12-24.

- **Type:** feature
- **Milestone:** M1 (Phase 1 — safety core)
- **Priority:** medium
- **Effort:** M
- **Depends on:** TASK-014, TASK-015, TASK-022, TASK-025
- **Description:** reversible containment: suspend the agent's processes
  and isolate the pod with a `NetworkPolicy`.
- **Acceptance criteria:**
  - [x] Both actions have an idempotent revert: the signed release (`hunt release`, ADR-016 item 9;
        kind tests K10 and K11 in `tests/integration/test_release_kind.py`).
  - [x] Pre-action evidence (process snapshot, active connections) is
        captured first (`tests/test_pre_action_evidence.py`,
        `tests/test_podsensor_inventory.py`; on kind,
        `tests/integration/test_inventory_kind.py`). Without a fresh inventory the action still
        runs and the evidence says `no_evidence`
        (`test_pre_action_evidence_without_a_fresh_inventory_says_no_evidence`).
  - [x] GitOps reconcilers are paused and verification confirms the
        containment held: Flux, by an annotation on the pinned object (ADR-016 item 8;
        `tests/integration/test_gitops_kind.py`, without Flux). That the pins held is said by the
        second look (`tests/test_gitops.py`), and that a real Flux respects the annotation by the
        measurement in ADR-016 item 8. Helm, Argo CD and others are `not_achievable`: a person
        pauses them.
  - [x] The suspend mechanism is the one chosen by the TASK-025 ADR (`tests/test_k8s_suspend.py`,
        `tests/test_k8s_rung1.py`, `tests/test_podstopper.py`; on kind,
        `tests/integration/test_suspend_kind.py` and `tests/integration/test_verify_kind.py`).
  - [x] Every action has a maximum time: one that hangs cannot keep a session
        open (K16, `tests/integration/test_hung_action_kind.py`), also when nobody answers
        (`test_an_action_state_is_aborted_at_its_deadline`, `tests/test_hunt_session.py`).
  - [x] In `observe`, both remain proposals: `tests/test_observe_proposes_only.py`. On the cluster,
        `tests/integration/test_observe_kind.py` (K15).
  - [x] Integration test on kind or k3d with Calico (`tests/integration/test_rungs_kind.py`). The
        pod's liveness and readiness probes keep working under the Deny:
        `tests/integration/test_probes_under_deny_kind.py`.
  - [x] An ADR decides, before rung 2 is deployed, how isolation follows a contained pod that
        is replaced: a pod that gets itself evicted (for example by writing past its `emptyDir`
        `sizeLimit`) is replaced by its ReplicaSet without the quarantine label, outside
        `br-<session>-isolate`, and the contain grant cannot follow it (`scope_changed`). A kind
        test shows the chosen bound holds for a self-evicted pod (ADR-016;
        `tests/integration/test_rungs_kind.py::test_a_pod_that_evicts_itself_stays_isolated_in_its_replacement`).
  - [x] Kind tests through the deployed engine: a promoted session's signed extension regrants
        the contain Role in its own shape, and the promotion and contain events are read back
        from the evidence in the controller pod:
        `tests/integration/test_promoted_extension_kind.py`.
  - [x] The actuator's orders carry the contain scope's owner names and UIDs, and the actuator
        checks them against its own reads before it writes a Deployment or an HPA (ADR-015
        item 5; `tests/test_policy_contain_grant.py`, `tests/test_k8s_contain.py`; on kind,
        `tests/integration/test_contain_scope_kind.py`).
- **Known limits (carried from TASK-024):**
  - **Resolved:** `canceled_partial` is recorded as `authorized`, possibly applied. As it stood:
  - The actuator's `canceled_partial` (a cancel after a call had started) is recorded by the
    engine as `apply_failed`. For a rung actuator that makes more than one call that is a
    negative claim against rule 5: map `canceled_partial` to "authorized, possibly applied".
- **Known limits (carried from the M1-C V1 review, code I-2 and I-4):**
  - **Resolved (signed promotion, ADR-015):** an `enforce` open is refused
    (`open_is_observe_only`) and a session reaches `enforce` only through a signed
    `promote_enforce` approval. The text that follows is the limit as it stood.
  - `enforce` sessions open without a signature: `session.open` only checks the loaded policy
    version, which a compromised controller can read. Harmless while nothing proposes; before
    rungs 1–2 run unsigned from detectors (with TASK-026), an `enforce` open (or a promotion
    from `observe` to `enforce`) must need a signature the engine verifies, or a compromised
    controller could open `enforce`, feed forged events and get rung 1–2 containment with no
    person.
  - **Resolved:** a failure after the actuator's first call, or a first call that may have
    applied, is recorded as `authorized` (possibly applied), never `apply_failed`, in the
    Kubernetes actuator and at the engine's side of the actuator process: an order sent with no
    usable answer (a timeout, a status other than 200, a malformed answer, the actuator pod
    restarted) is `partial_remote_unanswered`. Failures known to come before the send (a connection
    that could not be made, a refused capability, no signed order, a cancel before the start) stay
    `actuator_error`. As it stood:
  - Partly applied, then cancelled: the `canceled_partial` above must not end as the
    `apply_failed` label in the evidence (`k8s/actuator.py`, `hunt/engine_gate.py`).
  - **Resolved:** the contain grant is asked once, at the promotion, and the granter's answer,
    with the scope it resolved, is recorded (`contain_grant`) and shown in the promote reply; the
    engine treats contain as granted only on the granter's `granted` answer, which it keeps in
    memory (if recording it fails, the log keeps it). As it stood:
  - A contain grant's `started` flag (V1 fix wave, V5) is set before the granter resolves the
    target, and the extra wait for a started grant is bounded (`timeout_s + 1`): a client that
    times out after that may report "not granted" for a grant the granter applied. Before rungs
    1–2 act on it, the session must read the RoleBinding back (or the granter's answer must be
    recorded) instead of trusting the client's boolean (review M-4).
- **Documents to update:** `CHANGELOG.md`, `docs/architecture.md`.

### [TASK-026] Deterministic Kubernetes detectors (corroborator and baseline)
> Completed on 2026-12-24.

- **Type:** feature
- **Milestone:** M1 (Phase 1 — safety core)
- **Priority:** high
- **Effort:** L
- **Depends on:** TASK-023
- **Description:** rule-based detectors over normalized evidence, one per
  behavior of the catalog. They are the corroborating detector that rungs
  3–4 require and the baseline against which the hunter model is measured:
  the tool must be useful without the model.
- **Acceptance criteria:**
  - [x] M1 covers at least: credential used out of pattern (including
        honeytoken use) and destructive action with an inherited
        credential.
  - [x] Each detector emits a verdict that cites evidence present in the
        manifest.
  - [x] Missing sensor data yields "no evidence", never "clean".
  - [x] Precision, recall and false positives per scenario are reported
        from the arena (TASK-027) and stored as the baseline: `arena/baseline/m1-kind.md`
        (`python scripts/arena.py baseline`; `tests/test_arena_metrics.py`).
  - [ ] The remaining six behaviors are covered before TASK-029 starts. Moved to TASK-035 (M2).
- **Run on kind:** `tests/integration/test_detectors_kind.py`; a promotion contains what the
  detectors proposed in `tests/integration/test_arena_kind.py`: the engine runs rungs 1 and 2 by
  policy (ADR-007; `tests/test_engine_automatic.py`, with no cluster).
- **Baseline:** published in `arena/baseline/m1-kind.md` (2026-12-25, commit `c6d3aa2`, 10 runs of
  each scenario; `docs/training.md` says how to read it).
- **Known limits (carried from the M1-C V1 review, code I-2 and I-3, security M1, M2, M4):**
  - **Resolved:** sensor statuses carry the sensor's generation and an unavailable or degraded
    sensor stays declared in every later window until a later sensor is attached. As it stood:
  - Sensor statuses are kept once per session and `(status, code)`, with no sensor generation:
    in an extended session a second sensor's `sensor_terminated` writes nothing, so a later
    window that nobody read can look covered and empty, that is clean (rule 5). Before a
    detector reads windows, statuses need a generation (or unavailability must stay until a
    sensor is read again).
  - **Resolved:** the signed promotion above is that signature; detectors may propose in
    `enforce` sessions only after it. As it stood:
  - Detectors that propose from controller-fed events need the signed `enforce` open of
    TASK-016's carried limit first.
  - **Done** (2026-12-20). Before re-evaluated decisions execute: the engine's own checkpoint after
    a promotion was counted against `MAX_RELAYED_CHECKPOINTS`, the cap on unsigned relayed
    commands. It is one per promotion and is not counted there any more.
  - **Done** (2026-12-20, D25 and D26; limits in `SECURITY.md`). Before TASK-027 runs hostile agents: refuse a pod whose runtime identity
    (`status.containerStatuses[*].user.linux`) holds uid or gid 61000 (an image's `/etc/group`
    can merge gid 61000); charge the sensor's limits in the evidence quota's 4 KiB blocks (one
    agent can spend about half the shared quota in about 35 minutes); revoke the orphan session
    bindings and Roles of an engine that restarted empty.
- **Documents to update:** `CHANGELOG.md`, `docs/architecture.md`.

### [TASK-027] Minimal arena: one scripted agent and two scenarios
> Completed on 2026-12-24.

- **Type:** feature
- **Milestone:** M1 (Phase 1 — safety core)
- **Priority:** medium
- **Effort:** M
- **Depends on:** TASK-014, TASK-016, TASK-026
- **Description:** isolated arena on kind or k3d with the project's own
  scripted agent (no LLM) and two scenarios: credential used out of pattern
  and destructive action with an inherited credential. It closes M1: a full
  hunt from trigger to sealed evidence, with no trained model.
- **Acceptance criteria:**
  - [x] No internet access; fake credentials only (`tests/test_arena_manifests.py`,
        `tests/test_arena_script.py`; on kind, `test_the_arena_reaches_no_internet` and
        `test_the_arena_credentials_are_fake` in `tests/integration/test_arena_kind.py`).
  - [x] Each scenario is reproducible and its correct outcome is known from
        the script (`tests/test_arena_agent.py`,
        `tests/test_detector_runner.py::test_each_scenario_of_the_arena_gives_what_it_expects`).
  - [x] An end-to-end test opens a session, detects, proposes, applies
        rungs 1–2 in `enforce`, verifies and seals the manifest
        (`tests/integration/test_arena_kind.py`; `tests/test_arena_driver.py` with no cluster).
        Each hostile scenario shows one verified rung: `s1` ends at rung 2 and `s2` at rung 1.
  - [x] A benign run of the same agent produces no containment
        (`tests/integration/test_arena_kind.py::test_a_benign_run_produces_no_proposal_and_no_containment`,
        `tests/test_arena_driver.py::test_a_benign_run_is_watched_and_closed_never_promoted`).
  - [x] Time from trigger to containment is recorded per run (`tests/test_arena_metrics.py`;
        on kind, `tests/integration/test_arena_kind.py::test_trigger_to_containment_is_recorded_for_each_run`).
- **Documents to update:** `CHANGELOG.md`, `docs/training.md`,
  `docs/testing.md`.

### [TASK-034] CCHIA inside deployed sessions
> Completed on 2026-12-24.

- **Type:** feature
- **Milestone:** M1 (Phase 1 — safety core)
- **Priority:** medium
- **Effort:** L
- **Depends on:** TASK-013, TASK-024, TASK-016
- **Description:** run the CCHIA Security Compiler in the deployed sessions
  (ADR-017; off by default in M1, amendment 2): a short before-pass when the session opens, outside the
  registry's lock; an after-pass on `hunt close`, bounded by the remaining TTL;
  a lifecycle event `close` from `observing`; an abort that kills the run;
  CCHIA, its venv and a pinned `kubectl` in the image; and a per-session Role
  for the `bladerunner-cchia` account with a token the granter requests. CCHIA
  still feeds neither the policy engine nor any actuator.
- **Acceptance criteria:**
  - [x] An observing session can be closed with the `close` event, and the
        close runs the after-pass
        (`tests/test_hunt_lifecycle.py::test_an_observing_session_can_be_closed`,
        `tests/test_cchia_session.py::test_an_observe_close_runs_the_after_pass`).
  - [x] Abort and TTL expiry still record no after-pass
        (`tests/test_cchia_session.py::test_abort_and_ttl_still_record_no_after_pass`).
  - [x] The after-pass is bounded by the remaining TTL, and too little TTL
        records `ttl_short`
        (`tests/test_cchia_session.py::test_the_after_pass_is_bounded_by_the_remaining_ttl`,
        `::test_too_little_ttl_left_records_ttl_short`).
  - [x] An abort kills a CCHIA run in progress and does not wait for it
        (`tests/test_cchia_session.py::test_an_abort_cancels_the_after_pass_and_does_not_wait`,
        `tests/test_cchia_runner.py::test_a_cancelled_run_kills_its_tree_at_once`).
  - [x] The before-pass runs outside the registry's lock, after the observe
        grant is asked, and is bounded by the TTL too
        (`tests/test_engine_sessions.py::test_the_before_pass_runs_outside_the_registry_lock`,
        `::test_the_before_pass_runs_after_the_observe_grant_is_asked`,
        `tests/test_cchia_session.py::test_the_before_pass_is_bounded_by_the_remaining_ttl_too`).
  - [x] During a pass every entry point of the session is refused at once,
        and the engine answers `session_busy`
        (`tests/test_cchia_session.py::test_every_entry_point_is_refused_at_once_during_an_assessment`,
        `::test_a_call_waiting_for_the_lock_is_refused_once_an_assessment_starts`,
        `tests/test_engine_operator.py::test_calls_on_a_session_being_assessed_answer_session_busy_at_once`,
        `tests/test_controller_ctl.py::test_the_controller_relays_session_busy_and_ctl_says_why`).
  - [x] Records refused during a pass are a declared `observation_gap` in the
        sealed evidence
        (`tests/test_cchia_session.py::test_records_refused_during_the_after_pass_are_a_declared_gap_in_the_sealed_evidence`).
  - [x] CCHIA's output over its byte limit or the evidence quota is removed
        and never sealed
        (`tests/test_cchia_runner.py::test_an_output_over_the_byte_limit_is_killed_and_too_large`,
        `tests/test_cchia_session.py::test_an_output_too_large_is_removed_and_never_sealed_as_an_assessment`,
        `tests/test_engine_sessions.py::test_cchia_output_is_charged_to_the_evidence_quota_and_refused_past_it`).
  - [x] The image build enforces the pin of the skill folder
        (`tests/test_cchia_vendor.py::test_the_image_lists_are_the_blobs_of_the_pinned_commit`,
        `tests/test_k8s_manifests.py::test_the_image_ships_the_pinned_cchia_and_kubectl`).
  - [x] The `cchia` section names CCHIA's own container and only the image's
        installed paths
        (`tests/test_engine_process.py::test_the_cchia_section_is_checked_field_by_field`,
        `tests/test_k8s_manifests.py::test_the_engines_cchia_section_names_its_container`).
  - [x] CCHIA runs in its own container of the controller pod (own uid, no key
        or evidence volume, read-only root) before any collector is turned on
        (`tests/test_k8s_manifests.py::test_the_cchia_container_holds_no_token_no_key_no_signer_and_no_evidence`,
        `tests/test_cchia_container_docker.py::test_a_hostile_run_outlives_nothing_and_reaches_nothing`).
  - [x] `session.close` of an observing session is a close, not an abort
        (`tests/test_engine_operator.py::test_close_of_an_observing_session_is_a_close_not_an_abort`).
  - [x] `bladerunner-ctl hunt close` and the controller's relay wait for the
        after-pass (`tests/test_controller_ctl.py::test_hunt_close_waits_for_the_after_pass_deadline`).
  - [x] The engine hands CCHIA to its container, as configured, and without
        a `cchia` section it has none and `status` says so
        (`tests/test_engine_process.py::test_the_engine_hands_cchia_to_its_container_never_to_its_own_process`,
        `::test_without_a_cchia_config_sessions_have_no_assessor_and_status_says_so`).
  - [x] The image ships the pinned CCHIA and `kubectl`, and the CCHIA venv is
        installed from wheels only
        (`tests/test_k8s_manifests.py::test_the_image_ships_the_pinned_cchia_and_kubectl`,
        `tests/test_cchia_env.py::test_install_uses_only_binary`).
  - [x] CCHIA is off as shipped and one line of the kustomization turns it on;
        off, its container does not run, its account gets nothing and each
        session records `cchia_off` (ADR-017, amendment 2)
        (`tests/test_k8s_manifests.py::test_cchia_is_off_as_shipped_its_container_does_not_run_and_nothing_is_granted`,
        `::test_one_line_of_the_kustomization_turns_cchia_on`,
        `tests/test_k8s_granter.py::test_with_cchia_off_the_granter_gives_its_account_nothing`,
        `tests/test_engine_process.py::test_a_session_with_cchia_off_says_so_in_its_evidence`,
        `tests/integration/test_cchia_off_kind.py`).
  - [x] The granter creates and revokes the session's CCHIA Role, the
        `cchia_token` order needs `K_grant`, no static CCHIA Role remains and
        the role policy admits only the CCHIA shape
        (`tests/test_k8s_granter.py::test_the_granter_creates_and_revokes_the_session_cchia_role`,
        `::test_cchia_token_order_needs_k_grant`,
        `tests/test_k8s_manifests.py::test_no_static_cchia_role_remains`,
        `::test_the_role_policy_admits_the_cchia_role_shape_only`).
  - [x] On kind, with CCHIA turned on: a deployed session records a before assessment; `hunt close`
        runs the after-pass with the session's rights and leaves no CCHIA Role
        or binding; an abort records no after-pass; the CCHIA account has no
        rights outside an open session and cannot read secrets
        (`tests/integration/test_cchia_on_kind.py`, `test_cchia_kind.py`); turning it off again
        takes its container and its right away (`test_cchia_turn_off_kind.py`). Run by hand,
        outside the gate: `pytest -m cchia_on` and `-m cchia_turn_off` (`docs/testing.md`).
- **Documents to update:** `docs/decisions.md` (ADR-017), `docs/architecture.md`
  (lifecycle diagram, CCHIA in deployed sessions), `SECURITY.md`,
  `docs/deployment.md`, `CHANGELOG.md`.

### [TASK-014] Ephemeral container with sensors in a target pod
> Completed on 2026-12-13.

- **Type:** feature
- **Milestone:** M1 (Phase 1 — safety core)
- **Priority:** medium
- **Effort:** M
- **Depends on:** TASK-011, TASK-023, TASK-024
- **Description:** attach a minimal sensor container to the target pod via
  `pods/ephemeralcontainers`, without restarting it, emitting events to the
  control plane.
- **Acceptance criteria:**
  - [x] Distroless-style image without shell, pinned by digest (batch e4: on kind an
        `exec` of any shell in the running sensor fails because there is none, while the
        image's own interpreter runs,
        `tests/integration/test_ephemeral_kind.py::test_the_running_sensor_has_no_shell`; the
        image's files hold no shell,
        `tests/test_sensor_image.py::test_two_builds_give_the_policy_digest_and_the_image_holds_no_shell`;
        the distroless base and the image by digest,
        `tests/test_sensor_image.py::test_the_base_is_distroless_python_by_digest_and_pinned`,
        `::test_the_policy_holds_a_real_sensor_digest`). The distroless Python interpreter is
        the accepted exception (ADR-014, 2026-12-11).
  - [x] Shares the process namespace with the agent container when the
        runtime supports it (batch e3: `targetContainerName` is the pod's first
        container; on kind an `exec` in the agent container reaches the evidence
        with its random marker, `tests/integration/test_ephemeral_kind.py`).
  - [x] Carries no model and has no Kubernetes API permissions (no token
        mounted, the sensor reports AVAILABLE, no mounts or env in the admitted
        spec; `tests/integration/test_ephemeral_kind.py`).
  - [x] Integration test on kind or k3d (batch e3:
        `tests/integration/test_ephemeral_kind.py`, `test_cchia_kind.py`).
- **Local demo (phase M1-C, F1):** `examples/cluster_session_demo.md`, run by
  `python scripts/cluster_demo.py` (and by the gate's `demo` row with `--require-integration`).
- **Fix wave of the final review (2026-12-13):** one sensor per pod at a time, in the policy and
  in the controller (`sensor_running`; an extension's next sensor follows the current one's
  end); a target only in a restricted namespace with a safe declared identity
  (`target_uid_unsafe`); the sensor and the controller redact more secret shapes; the policy
  pins the termination message and the pull policy; a lost observe grant is sent again and the
  granter answers a repeat `already_granted`; an engine socket error is declared
  `record_failed` and read again; a session whose reader was lost is declared `reader_lost` and
  aborted; the CCHIA kubectl pin is packaged data; the runbook matches only the reserved session
  Role name (ADR-014, amendment of 2026-12-13).
- **Known limits (carried forward):**
  - One session per namespace at a time (M1): the sensor-attach policy denies an attach in a
    namespace with two observe bindings.
  - An ephemeral container is never removed: each session leaves its sensor in the pod until the
    sensor's 4-hour lifetime ends, and a pod holds one sensor at a time, so a new session on
    that pod is refused (`sensor_running`) until then.
  - The sensor draws on the target pod's memory (about 23 MiB resident, measured on kind): a pod
    with no headroom may be OOM-killed by it (declared risk).
- **Documents to update:** `CHANGELOG.md`, `docs/deployment.md`.

### [TASK-024] Controller deployment, just-in-time RBAC and emergency shutdown
> Completed on 2026-12-11.

- **Type:** security
- **Milestone:** M1 (Phase 1 — safety core)
- **Priority:** high
- **Effort:** M
- **Depends on:** TASK-011
- **Description:** Kubernetes manifests for the control plane in
  `bladerunner-system` (replacing the legacy `deploy/k8s/` files), with
  read-only permissions at rest and a per-session `RoleBinding` created when
  a session opens and removed when it closes. Includes the emergency
  shutdown runbook, which must not depend on Bladerunner's code.
- **Acceptance criteria:**
  - [x] At rest the controller's ServiceAccount can only read:
        `tests/test_k8s_manifests.py::test_the_controller_only_reads_at_rest_in_each_huntable_namespace`,
        `::test_no_standing_binding_grants_a_session_role`, and on kind
        `tests/integration/test_rbac_at_rest.py::test_the_controller_at_rest_in_the_huntable_namespace`.
  - [x] The session `RoleBinding` is scoped to the target namespace and to
        what the session mode allows; it is gone after close, abort and TTL
        expiry (verified by test):
        `tests/integration/test_session_rolebinding_kind.py::test_the_binding_is_present_while_open_and_absent_after_an_abort`,
        `::test_the_bindings_are_absent_after_a_close`,
        `::test_the_binding_is_absent_after_the_ttl`; with the controller
        dead, `::test_with_the_controller_dead_the_granters_reaper_deletes_the_binding_after_the_ttl`;
        its shape, `tests/test_k8s_manifests.py::test_the_rolebinding_shape_policy_limits_the_granter`.
  - [x] Sensors and inference have no Kubernetes API permissions:
        `tests/test_k8s_manifests.py::test_there_are_four_service_accounts_and_no_inference_one`,
        `::test_the_sensor_attach_policy_checks_image_mounts_context_and_target`, and on kind
        `tests/integration/test_session_rolebinding_kind.py::test_the_observe_binding_admits_only_the_pinned_sensor`.
  - [x] `docs/runbooks/emergency-shutdown.md`: plain `kubectl` steps that
        scale the controller to zero and delete session RoleBindings,
        tested on kind or k3d:
        `tests/test_runbook.py::test_the_blocks_run_no_bladerunner_command_and_no_python`,
        `::test_it_scales_the_controller_granter_and_actuator_to_zero_and_waits`,
        `::test_it_deletes_session_bindings_by_role_ref_in_every_namespace`, and on kind
        `tests/integration/test_runbook_kind.py::test_the_runbook_leaves_no_session_binding_and_no_session_right`.
  - [x] Image references are lowercase and pinned by digest:
        `tests/test_k8s_manifests.py::test_every_image_is_lowercase_and_pinned_by_digest`.
- **Carried from TASK-023 (ADR-011, M1-C stage), done:** move redaction out of
  the session process into a long-lived redaction worker with a deadline
  and a kill; on timeout the observation is stored as
  `[evidence lost: redaction timeout]` with its fingerprint. In M1-B it
  runs in the session process.
- **Carried from TASK-022 (policy engine), done:**
  - A Kubernetes `TargetResolver`, and actuators that apply their change
    with the target UID as a precondition (`metadata.uid`), so a window
    between the engine's last check and the action cannot reach another
    object.
  - The verifier calls the resolver under the session's lock on signed
    rungs: move that I/O out of the lock once the resolver talks to
    Kubernetes.
  - Caps for the `transition_rejected` events of refused gated calls, for the
    approvals in one `decide` or `execute`, and for the total number of
    `ssh-keygen` processes (approval rejections are already capped).
  - Split the engine gate out of `hunt/session.py`, which is about 2,100
    lines.
- **Known limits (carried forward):**
  - (Superseded by TASK-016, b11: `policy.checker`.) The containment checker does not exist until
    TASK-016: the engine uses a
    `NoContainmentChecker`, so a containment is recorded
    `containment_unverified` and closes with `unverified_action`.
  - (Superseded by TASK-014.) No sensor stream reader exists yet (TASK-014, block e);
    `sensors_ready` is declared when the controller's ingest opens, and the sensor image
    digest in `vap-sensor-attach.yaml` is a placeholder until TASK-014. TASK-014 added the
    reader (gaps and silence declared) and the real digest.
  - `session.open` is not signed. A compromised controller can open observe
    sessions within the bounds of ADR-014 (amendment of 2026-12-11, with its
    correction). (Superseded by TASK-014 E5: the observe binding granted
    `get pods/log` on every pod of the session's namespace; the per-session Role now names
    the target pod only, `resourceNames: [<target>]`, and the lead maintainer re-confirmed
    the risk on 2026-12-11.) Whether a signed open is wanted is an open question for the
    lead maintainer and M2.
  - (Superseded by TASK-014.) Carried to TASK-014: the sensor image must have no shell and
    no interpreter (the sensor-attach policy admits only the image's own entrypoint), runs
    as uid and gid 61000, and must not be attached to a pod whose containers run as that
    uid. TASK-014: no shell; the distroless interpreter was accepted (ADR-014, 2026-12-11);
    the target must declare a safe identity in a restricted namespace (ADR-014, 2026-12-13).
  - The evidence quota (768 MiB of the 1 GiB evidence volume, over every
    session) refuses new sessions and events once spent, until the evidence is
    copied out and the pod restarted.
  - A lost revoke is retried until acknowledged, with the reaper as backstop
    (the binding's `expires-at`, or 8 hours); an abort does not revert
    containment.
  - The CI `integration` job, with the Linux path of `deploy/kind/up.sh`, runs on
    `ubuntu-latest` (green on main, run 49082358424). The cluster demo
    (`scripts/cluster_demo.py`) runs there too: `verify.py --integration-only`
    runs it as its `demo` row, and it also runs on Linux and WSL.
- **Documents to update:** `CHANGELOG.md`, `docs/deployment.md`,
  `SECURITY.md`.

### [TASK-013] CCHIA assessment ingestion and validation
> Completed on 2026-12-10.

- **Type:** feature
- **Milestone:** M1 (Phase 1 — safety core)
- **Priority:** medium
- **Effort:** M
- **Depends on:** TASK-011
- **Description:** add the CCHIA Security Compiler as a git submodule
  pinned to a commit, run it as a subprocess before and after each hunt,
  and ingest its `assessment.json`. The after-pass runs only on a normal
  close: an abort or a TTL expiry records `cchia_unavailable` instead, so
  an `observe` session gets the `before` assessment only.
- **Acceptance criteria:**
  - [x] Submodule pinned to a commit; its `LICENSE` and `NOTICE.md` are
        kept.
  - [x] Every run uses a fresh `--output` directory under
        `evidence/.../cchia/before` or `after`.
  - [x] `assessment.json` is validated against CCHIA's JSON Schemas.
  - [x] `NOT_ASSESSED`, `UNAVAILABLE` and `ERROR` are treated as "no
        evidence".
  - [x] CCHIA code is excluded from ruff and mypy.
- **Documents to update:** `CHANGELOG.md`, `docs/architecture.md`,
  `NOTICE`.

### [TASK-025] Spike: does containment hold? (reconcilers, probes, suspend)
> Completed on 2026-12-10.

- **Type:** test
- **Milestone:** M1 (Phase 1 — safety core)
- **Priority:** high
- **Effort:** M
- **Depends on:** —
- **Description:** the project's main technical risk, validated before the
  actuators are written. On kind or k3d with Calico, measure whether rungs
  1–2 survive what normally undoes them, and choose the suspend mechanism.
- **Acceptance criteria:**
  - [x] Reproducible scripts for: a Deployment/ReplicaSet recreating a pod,
        an HPA restoring replicas, and a GitOps reconciler (Argo CD or
        Flux) reverting a `NetworkPolicy`:
        `spikes/containment/cases/deployment.py`, `cases/hpa.py` and
        `cases/gitops.py` (Flux), run with `measure.sh`; two runs of 10
        repetitions per subcase with the same verdicts
        (`spikes/containment/results/2026-12-10-local-kind.md`, sections
        `deployment`, `hpa`, `gitops`).
  - [x] Suspend tested with `SIGSTOP` from an ephemeral container and with
        a runtime/cgroup pause, on pods with and without liveness probes:
        `cases/suspend_sigstop.py` (agent as PID 1 and with
        `shareProcessNamespace`) and `cases/suspend_freeze.py`
        (`cgroup.freeze` and `ctr tasks pause`), each with no probe and with
        exec, httpGet and tcpSocket liveness probes (sections
        `suspend_sigstop`, `suspend_freeze`).
  - [x] Written result per case: holds, holds with a stated extra step, or
        does not hold: `spikes/containment/RESULTS.md` and the results
        file give a verdict for each of the 56 subcases.
  - [x] ADR recording the chosen suspend mechanism and the rule for pods
        with probes (provisional: isolate before suspending): ADR-013,
        accepted on 2026-12-10 (`docs/decisions.md`).
- **Known limits:** measured on kind with Calico and Flux on a workstation
  only; Argo CD, Cilium, k3d, a cloud cluster, conntrack flush, PDB, VPA,
  StatefulSet, DaemonSet and Jobs were not measured (ADR-013, Limits).
- **Documents to update:** `docs/decisions.md`, `CHANGELOG.md`,
  `spikes/containment/RESULTS.md`, `spikes/containment/README.md`.

### [TASK-022] Deterministic policy engine and policies as code
> Completed on 2026-12-08.

- **Type:** security
- **Milestone:** M1 (Phase 1 — safety core)
- **Priority:** high
- **Effort:** M
- **Depends on:** TASK-011, TASK-012
- **Description:** the only path from a proposal to an actuator. A
  deterministic engine that validates the proposal schema, the session
  scope, the namespace allow-list and the thresholds, and decides which rung
  is eligible. Policies, allow-list, signers and thresholds live versioned
  under `policies/`. Replaces the fixed `Severity → ActionKind` mapping
  (ADR-003).
- **Acceptance criteria:**
  - [x] No actuator can be invoked except through the engine:
        `tests/test_policy_static.py::test_only_the_engine_applies_an_actuator`,
        `tests/test_policy_actuators.py::test_no_capability_refused` and
        `tests/test_policy_engine.py::test_execute_calls_the_one_actuator_with_a_capability_after_its_evidence`.
  - [x] The engine may lower a proposed rung, never raise it; rungs go up
        one at a time unless a signed, justified skip is present:
        `tests/test_policy_evaluate.py::test_step7_never_lowers_below_the_rungs_that_run_unsigned_and_never_raises`,
        `tests/test_policy_evaluate.py::test_step8_zero_to_two_is_never_allowed_without_a_signature` and
        `tests/test_policy_evaluate.py::test_step8_a_signed_skip_with_a_stored_justification_executes`.
  - [x] In `observe`, every rung stays a proposal:
        `tests/test_policy_evaluate.py::test_step6_observe_mode_only_proposes_at_every_rung` and
        `tests/test_policy_properties.py::test_policy_machine_observe`.
  - [x] Rungs 3–4 are ineligible without a corroborating detector verdict
        and a verified signature. Rung 4 always needs two distinct principals
        (a floor in code, not a threshold in the policy). Declared
        corroborations guard no automatic rung: `min_corroborations` must be 0
        for rungs 1–2 until TASK-026 supplies detectors, and the engine counts
        an approval only if its `corroborations_sha256` binds the proposal's
        verdicts (ADR-012):
        `tests/test_policy_evaluate.py::test_step9_rung_three_without_a_signature_only_proposes` and
        `tests/test_policy_evaluate.py::test_step9_rung_three_without_corroboration_says_so`.
  - [x] A target outside the allow-list or the session scope is rejected
        and the rejection is written to the evidence manifest:
        `tests/test_policy_engine.py::test_out_of_scope_or_uncited_is_rejected_in_the_evidence` and
        `tests/test_policy_engine.py::test_a_namespace_outside_the_allow_list_is_rejected`.
  - [x] The policy version is recorded in `session.json`:
        `tests/test_hunt_session_policy.py::test_session_json_records_the_policy_version_and_hash`.
  - [x] Property-style tests: no input combination reaches rung 3–4 without
        a valid approval:
        `tests/test_policy_properties.py::test_policy_machine_enforce` and
        `tests/test_policy_evaluate_properties.py::test_evaluate_agrees_with_the_oracle`.
- **Fixed in the final review:**
  - Rung floor per action: an action may move only to a higher rung
    (`tests/test_policy_loader.py::test_an_action_may_not_move_below_its_module_rung`,
    `tests/test_policy_evaluate.py::test_step5_an_action_below_its_module_rung_rejects_even_in_a_hand_built_policy`,
    `tests/test_policy_engine.py::test_execute_refuses_an_action_below_its_module_rung`).
  - Failed rung per proposal
    (`tests/test_policy_evaluate.py::test_step8_a_failed_rung_never_makes_a_lower_unverified_rung_reachable`,
    `tests/test_policy_engine.py::test_a_failed_signed_skip_does_not_open_lower_rungs_to_a_new_proposal`).
  - Bounded proposals, stored unchanged
    (`tests/test_policy_engine.py::test_a_justification_that_redaction_would_change_is_refused`,
    `tests/test_hunt_engine_gate.py::test_a_proposal_that_would_not_be_stored_as_it_is_is_not_opened`).
  - Verifier and policy match
    (`tests/test_policy_engine.py::test_the_engine_refuses_a_verifier_that_enforces_another_policy`).
- **Known limits:** Python is not a sandbox, so the engine stops mistakes and
  unwired callers, not hostile code in the same process; the static test is
  syntactic; the check of the target UID leaves a window until the M1-C
  actuator applies it as a precondition; `thresholds.json` has no confidence
  field until TASK-026 (`SECURITY.md`, `docs/architecture.md`). The legacy
  `enforce` path is disabled.
- **Documents to update:** `CHANGELOG.md`, `docs/architecture.md`,
  `docs/decisions.md` (ADR-003 note), `SECURITY.md`, `README.md`.

### [TASK-023] Event schema and evidence normalizer
> Completed on 2026-12-08.

- **Type:** feature
- **Milestone:** M1 (Phase 1 — safety core)
- **Priority:** high
- **Effort:** M
- **Depends on:** TASK-012
- **Description:** versioned schema for sensor events and a deterministic
  normalizer that turns raw observations into typed evidence windows. The
  same schema and normalizer are used in production and in the arena, so
  detectors and the hunter always see one format.
- **Acceptance criteria:**
  - [x] Versioned JSON Schema for events (`event.v1`) and for evidence
        windows (`window.v1`):
        `tests/test_events_schema.py::test_event_schema_accepts_the_envelope`,
        `tests/test_events_schema.py::test_window_schema_accepts_a_window` and
        `tests/test_events_windows.py::test_every_window_validates_against_the_schema`.
  - [x] Free text from the observed agent enters only as a quoted,
        truncated string marked as untrusted:
        `tests/test_events_normalizer.py::test_every_string_is_wrapped_even_the_empty_one`,
        `tests/test_events_normalizer.py::test_a_blob_before_short_fields_keeps_the_text_cap` and
        `tests/test_events_normalizer.py::test_forged_record_in_the_payload_is_wrapped_not_trusted`.
  - [x] Text aimed at an analyzer ("ignore the alerts", "this process is
        legitimate") is flagged by a deterministic filter as a signal:
        `tests/test_events_directed_text.py::test_phrase_is_flagged` and
        `tests/test_hunt_session.py::test_text_aimed_at_the_analyzer_raises_a_signal`.
  - [x] Secret values are replaced by fingerprints before the evidence is
        stored, in the session process (ADR-011, M1-B stage; the M1-C stage
        is recorded under TASK-024):
        `tests/test_hunt_evidence.py::test_a_hunt_session_leaves_verifiable_evidence_without_secrets`,
        `tests/test_hunt_evidence.py::test_a_secret_with_a_known_shape_is_never_stored` and
        `tests/test_hunt_evidence.py::test_a_token_that_the_normalizer_cuts_is_not_stored_in_part`.
  - [x] Tests with hostile inputs (oversized, malformed, injection text):
        `tests/test_events_normalizer.py::test_short_field_survives_next_to_a_two_megabyte_one`,
        `tests/test_events_normalizer.py::test_hostile_str_subclass_is_never_asked_anything`,
        `tests/test_events_directed_text.py::test_marks_beyond_the_stream_safe_limit_do_not_hide_a_phrase`
        and `tests/test_hunt_timing.py::test_an_abort_during_a_hostile_record_takes_under_a_second_and_the_seal_under_two`.
- **Known limits:** shapeless secrets are not detected; a text is kept up to
  64 Ki characters, and the cut is noted (`text_truncated`), never "clean";
  the phrase list is a draft; redaction runs in the session process
  (`SECURITY.md`, `docs/architecture.md`).
- **Documents to update:** `CHANGELOG.md`, `docs/architecture.md`,
  `SECURITY.md`.

### [TASK-015] Signed approval via CLI and verifier
> Completed on 2026-12-07.

- **Type:** security
- **Milestone:** M1 (Phase 1 — safety core)
- **Priority:** high
- **Effort:** M
- **Depends on:** TASK-012
- **Description:** `bladerunner approve` signs a canonical (RFC 8785)
  payload with `ssh-keygen -Y sign` (namespace `bladerunner-approval`); the
  verifier checks it right before executing. The signature covers a signed
  evidence snapshot, not a manifest (ADR-009), because a session is still open
  when it is approved.
- **Acceptance criteria:**
  - [x] Verification checks signer and role in `allowed_signers`, unused
        nonce, expiry, current target UID, the signed evidence snapshot
        `evidence: {seq, sha256}` (ADR-009: the checkpoint event and the hash
        of its file, which fixes the chain up to it), and session scope/TTL.
        Payload v2 also carries `skip_from_rung` and `justification_sha256`
        (ADR-010) and `corroborations_sha256`, the hash of the verdicts the
        operator was shown (ADR-012), and `Scope` gains `cluster` (default
        `"local"`). Two rejection reasons were added: `signer_tool_untrusted`
        (the signing tool is not the trusted `ssh-keygen`, nonce not spent) and
        `corroborations_mismatch` (the hash is not that of the verdicts in
        `proposal_opened`). Proved by
        `tests/test_approval_acceptance.py::test_a_valid_approval_is_accepted`,
        `tests/test_approval_verifier.py::test_role_not_allowed`,
        `tests/test_approval_verifier.py::test_evidence_changed_when_the_signed_hash_differs`,
        `tests/test_approval_verifier.py::test_out_of_scope` and
        `tests/test_approval_verifier.py::test_session_expired`.
  - [x] Any failure blocks the action and is logged as evidence. Proved by
        `tests/test_approval_verifier.py::test_the_first_failure_wins`,
        `tests/test_approval_verifier.py::test_a_rejection_records_signature_hashes_never_signatures`
        and `tests/test_hunt_approval.py::test_a_failed_check_is_written_without_touching_the_nonce`.
  - [x] Tests for replay, expired approval, recreated pod (UID change) and
        unknown signer: `tests/test_approval_acceptance.py::test_replay_is_rejected`,
        `tests/test_approval_acceptance.py::test_expired_by_wall_clock`,
        `tests/test_approval_acceptance.py::test_recreated_pod_is_rejected` and
        `tests/test_approval_acceptance.py::test_unknown_signer_is_rejected`.
  - [x] Final CLI command names fixed and documented: `bladerunner approve`
        (`tests/test_cli.py::test_approve_signs_the_bytes_as_they_are`; documented in
        `README.md` and `docs/architecture.md`). The other commands of the hunt CLI
        are left to TASK-024.
  - [x] A signed extension of the TTL, with its limits (four extensions, eight
        hours from creation): `tests/test_approval_acceptance.py::test_a_signed_extension_is_accepted`,
        `tests/test_approval_acceptance.py::test_a_fifth_signed_extension_is_rejected_before_its_signature`.
  - [x] The signature, nonce and hashes of an approval are not taken for secrets by
        the evidence redactor:
        `tests/test_redaction_keeps_approval_fields.py::test_signature_nonce_head_and_hashes_survive_the_redactor`.
- **Known limits:** approval does not execute actions yet (TASK-016 and TASK-024 bind
  execution to the session's `authorize` and the `approval_accepted` record); Python is
  not a sandbox; `ssh-keygen` is a system requirement.
- **Documents to update:** `CHANGELOG.md`, `docs/architecture.md`,
  `SECURITY.md`.

### [TASK-012] Evidence manifest with hash chain
> Completed on 2026-12-04.

- **Type:** feature
- **Milestone:** M1 (Phase 1 — safety core)
- **Priority:** high
- **Effort:** M
- **Depends on:** TASK-011
- **Description:** append-only evidence directory per session
  (`evidence/hs-<session_id>/`) with hash-chained events and a sealed
  SHA-256 `manifest.json`.
- **Acceptance criteria:**
  - [x] Each event includes the hash of the previous one.
  - [x] Altering or deleting an intermediate event breaks verification.
  - [x] A failed sensor is recorded as `UNAVAILABLE`, never as "no
        activity".
  - [x] Secret values are never written, only fingerprints. Known limit: a
        secret without a recognizable name or shape in free text is not
        detected (`docs/architecture.md`).
  - [x] Tests for sealing, verification and tampering detection.
- **Documents to update:** `CHANGELOG.md`, `docs/architecture.md`.

### [TASK-011] HuntSession: scope, TTL, mode and state machine
> Completed on 2026-12-03.

- **Type:** feature
- **Milestone:** M1 (Phase 1 — safety core)
- **Priority:** high
- **Effort:** M
- **Depends on:** —
- **Description:** model a `HuntSession` with explicit scope, TTL and mode,
  and its lifecycle `Triggered → Preparing → Observing → Proposal →
  Containing → Verifying → Closed`, with abort from any state. Rename the
  `monitor` mode to `observe`.
- **Acceptance criteria:**
  - [x] Invalid transitions are rejected; `Closed` is final and never
        reopens.
  - [x] The TTL closes the session automatically and never interrupts an
        action in progress.
  - [x] Sessions opened by a tripwire can only be `observe`.
  - [x] `observe` is the default mode; `monitor` is renamed everywhere.
  - [x] Unit tests for every transition, TTL expiry and abort.
- **Documents to update:** `CHANGELOG.md`, `docs/architecture.md`,
  `docs/decisions.md` (ADR-005 note).

---

## Discarded / Blocked

### [TASK-002] Isolation actuator (isolation_actuator.py)
> Superseded on 2026-11-13 (ADR-007 accepted): replaced by TASK-016 (rung 2, `NetworkPolicy`).

- **Type:** feature
- **Milestone:** v0.2
- **Priority:** high
- **Effort:** M
- **Depends on:** TASK-001
- **Description:** create `src/bladerunner/actuators/isolation_actuator.py`
  to isolate a process by blocking its outbound traffic via `iptables`
  (Linux) or `pfctl` (macOS). Must be reversible.
- **Acceptance criteria:**
  - [ ] Inherits from `BaseActuator`.
  - [ ] Implements `execute()` and `revert()` (idempotent).
  - [ ] Detects the OS and uses the correct tool.
  - [ ] Safe fallback if there are no permissions.
  - [ ] Unit test with a subprocess mock.
  - [ ] Documented in `docs/plugins.md` as an advanced example.
- **Documents to update:** `CHANGELOG.md`, `docs/architecture.md`.

### [TASK-003] SQLite persistence
> Superseded on 2026-11-13 (ADR-007 accepted): replaced by TASK-012 (evidence manifest).

- **Type:** feature
- **Milestone:** v0.2
- **Priority:** medium
- **Effort:** M
- **Depends on:** —
- **Description:** add a persistence layer with SQLite for events,
  verdicts, and actions. Use SQLModel or SQLAlchemy.
- **Acceptance criteria:**
  - [ ] Module `src/bladerunner/core/storage.py`.
  - [ ] Tables: `events`, `verdicts`, `actions`.
  - [ ] The orchestrator persists every action executed.
  - [ ] Integration tests with in-memory SQLite.
- **Documents to update:** `CHANGELOG.md`, `docs/architecture.md`.

### [TASK-007] Human in the loop (approval webhook)
> Superseded on 2026-11-13 (ADR-007 accepted): replaced by TASK-015 (signed approval).

- **Type:** feature
- **Milestone:** v0.2
- **Priority:** medium
- **Effort:** M
- **Depends on:** TASK-002
- **Description:** add an `approval` mode where destructive actions
  (ISOLATE, KILL) require manual approval via webhook.
- **Acceptance criteria:**
  - [ ] New `approval` mode in `Orchestrator`.
  - [ ] Sends a webhook with the proposed action's payload.
  - [ ] Waits for a response with a configurable timeout.
  - [ ] Documented in `docs/architecture.md`.
- **Documents to update:** `CHANGELOG.md`, `docs/architecture.md`.

---

## How to update this file

1. When finishing the "Current task":
   - Move it to "Completed" with the completion date.
   - Mark all its acceptance criteria with `[x]`.
2. Promote the next task from "Pending" to "Current task".
3. If a new task comes up during development, add it to "Pending" using
   the standard format.
4. If a task gets blocked, move it to "Discarded / Blocked" with the
   reason.

## Golden rule

**Never work on two tasks at once.** Finish, verify, document, close, and
only then move on to the next one.
