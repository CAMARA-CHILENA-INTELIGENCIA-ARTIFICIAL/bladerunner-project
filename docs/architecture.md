# Bladerunner Architecture

> **The sections from "Overview" onward describe the v0.1 host-level MVP
> (legacy).** The target architecture — control plane, hunt sessions, policy
> engine, signed approvals, evidence manifest — is defined in ADR-007
> (`docs/decisions.md`) and will replace those sections task by task, starting
> with TASK-011.

## Hunt session lifecycle

A hunt session moves through the states below. The transition table in
`src/bladerunner/hunt/lifecycle.py` is the single source of truth; this
diagram is generated from it and a test fails if they drift apart. `authorize`
is only accepted in `enforce` mode, `ttl_expired` is emitted only by the
session clock, and `abort` closes the session from any non-final state.

<!-- BEGIN GENERATED: hunt-lifecycle -->
```mermaid
stateDiagram-v2
    [*] --> triggered
    triggered --> preparing: prepare
    preparing --> observing: sensors_ready
    observing --> proposal: propose
    proposal --> observing: reject
    proposal --> containing: authorize (enforce only)
    containing --> verifying: action_finished
    verifying --> closed: containment_held
    verifying --> proposal: containment_failed
    triggered --> closed: ttl_expired
    preparing --> closed: ttl_expired
    observing --> closed: ttl_expired
    proposal --> closed: ttl_expired
    triggered --> closed: abort
    preparing --> closed: abort
    observing --> closed: abort
    proposal --> closed: abort
    containing --> closed: abort
    verifying --> closed: abort
    closed --> [*]
```
<!-- END GENERATED: hunt-lifecycle -->

Known limits:

- The TTL is evaluated when the session is used, so its owner must poll `state`.
- An expired session waits for an action or verification in progress. If that hangs, only
  `abort` closes the session.
- Evidence is written under the session lock: a disk write that hangs also blocks `abort`.
- If writing evidence fails or is interrupted, the session closes from any state and its
  evidence stays unsealed.
- Two interruptions within the same cleanup can leave the session busy: it ignores its TTL
  and accepts only `abort`, which closes it unsealed.

Rules for code that acts on a session:

- Check `expires_at` just before acting: the TTL can run out while `authorize` is recorded.
- If `authorize` raises anything other than `TransitionRejected`, do not act, and abort the
  session: it may be left in `containing`, which the TTL does not close.
- Evidence can show an authorization or an extension whose caller was told it was rejected,
  when an abort arrived during the write. It does not prove that an action ran.

## Overview

Four decoupled layers connected by an event bus:

1. Sensors → generate `Event`s.
2. Detectors → consume `Event`s and produce `Verdict`s.
3. Orchestrator → aggregates verdicts and decides on an `Action`.
4. Actuators → execute the `Action`.

```
+-----------+  Event   +----------+  Verdict  +--------------+
|  Sensor   | -------> | Detector | --------> | Orchestrator |
+-----------+          +----------+           +--------------+
                                                    |
                                                 Action
                                                    v
                                              +-----------+
                                              | Actuator  |
                                              +-----------+
```

## Design principles

- External observation: does not require access to the agent's code.
- Graduated countermeasures: log → alert → restrict → isolate → kill.
- Optional human in the loop: `observe` vs. `enforce`.
- Extensible: plugins for sensors/detectors/actuators.
- Defensive by design.
- Auditable.

## MVP components

- `ProcessSensor` (psutil).
- `RuleBasedDetector` (CPU>90, connections>100, open_files>500).
- `AnomalyDetector` (z-score).
- `LogOnlyActuator`, `ProcessKillerActuator`.
- `Orchestrator`.

## Data model

- `Event` (timestamp, kind, source, agent_id, data).
- `Verdict` (is_anomalous, severity, reason, score).
- `Action` (kind, target_agent_id, severity, reason).

## Severity → action mapping

| Severity | Action |
|---|---|
| INFO | LOG |
| LOW | LOG |
| MEDIUM | ALERT |
| HIGH | ISOLATE |
| CRITICAL | KILL |

In `observe` mode, ISOLATE and KILL are downgraded to ALERT.
