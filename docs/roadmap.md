# Roadmap

Bladerunner is an incident-response kit for autonomous agents on Kubernetes:
deployed on demand, bounded in scope and time, with a signed human approval
for anything irreversible (ADR-007, accepted 2026-11-13). The order puts
first what makes the tool safe and only then what makes it powerful.

Each phase ends with progress documentation delivered to the Security and
Governance commission, which validates the move to the next one.

> **Exception to the rule above:** the project's direction authorized the start of M2 on 2026-12-25.
> The audit by the Security and Governance commission is still pending, and must happen before the
> tool is used or a final version is released.

## v0.1 — host-level MVP (done, legacy)

- [x] ProcessSensor, RuleBasedDetector, AnomalyDetector
- [x] LogOnlyActuator, ProcessKillerActuator
- [x] CLI, minimal REST API, end-to-end demo, CI

Kept until replaced. Not the target design: it watches one host process and
maps severity to actions automatically.

## M1 — Phase 1: safety core ("working tool")

Runs on kind or k3d. Needs no GPU and no trained model.

- [x] HuntSession: scope, TTL, mode, state machine (TASK-011)
- [x] Evidence manifest with hash chain (TASK-012)
- [x] Signed approval and verifier (TASK-015)
- [x] Deterministic policy engine, policies as code (TASK-022)
- [x] Spike: does containment hold? (TASK-025)
- [x] Event schema and evidence normalizer (TASK-023)
- [x] Controller, just-in-time RBAC, emergency shutdown (TASK-024)
- [x] CCHIA Security Compiler ingestion (TASK-013)
- [x] Ephemeral container with sensors (TASK-014)
- [x] Rungs 1–2: suspend, isolate network (TASK-016)
- [x] Deterministic Kubernetes detectors (TASK-026)
- [x] Minimal arena: one scripted agent, two scenarios (TASK-027)
- [x] CCHIA inside deployed sessions (TASK-034)

**Exit criteria:** a full hunt, from trigger to sealed evidence, on both
scenarios; containment holds against ReplicaSet and GitOps reconciliation;
no action without the policy engine; zero irreversible actions possible
without a valid signature.

## M2 — Phase 2: hunter and containment

Done in four parts, in order. Only M2-D needs the project's compute (cluster
and a 24 GB GPU); the others run on kind or k3d.

### M2-A — sensor and containment debt

- [ ] Sensor and detector debt left by M1
- [ ] Container identity of an observed process (TASK-037)
- [ ] Repeated verification of a containment (TASK-036)
- [ ] Rung 2 never `held` for a pod in the node's network (TASK-040)

### M2-B — full arena and new detectors

- [ ] Full arena: three agents, eight scenarios (TASK-021)
- [ ] Deterministic detectors for the other six behaviors (TASK-035)

### M2-C — rungs 3–4 and the node agent

- [ ] Rungs 3–4: revoke, terminate (TASK-018)
- [ ] Release by signature from `verifying` (TASK-039)
- [ ] Network sensor (TASK-001) and per-session node agent (TASK-019)
- [ ] Tripwires: honeytokens and trigger webhook (TASK-020)
- [ ] Off-node evidence store (TASK-031)
- [ ] Operator notifications and post-incident review (TASK-032)

### M2-D — the model

- [ ] Inference service and hunter JSON contract (TASK-017)
- [ ] Dataset capture and labeling (TASK-028)
- [ ] Hunter fine-tuning, acceptance gates, model card (TASK-029)
- [ ] Signed images and weights (TASK-030)

### M2 — no part yet

- [ ] Key shapes that the sensor does not omit (TASK-038)

**Exit criteria:** 8 of 8 scenarios covered; 100% of hunter outputs valid
against the contract; hunter metrics reported against the deterministic
baseline; containment holds in every test scenario.

## M3 — Phase 3: validation and release

- [ ] Auditor package, academic review, red-team findings triaged,
      Spanish documentation, published version and model (TASK-033)

## Later

Other environments (hosts, Windows), multi-agent scenarios (CrewAI,
OpenHands), preference tuning (DPO) of the hunter, and agent-specific CCHIA
checks. The earlier v0.2–v1.0 plan (dashboard, SQLite, RL environments) was
replaced by ADR-007; see "Deferred" in `TASKS.md`.
