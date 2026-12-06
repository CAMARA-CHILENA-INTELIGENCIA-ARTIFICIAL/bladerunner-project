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
- A session lasts 4 hours at most, and each extension adds 1 hour at most. Both values are
  provisional until TASK-027 measures them. The number of extensions is not limited.
- An expired session waits for an action or verification in progress. If that hangs, only
  `abort` closes the session.
- `abort` never waits for another call. It closes the session at once, and the operations in
  progress record it and seal the evidence when they end, so `manifest_sha256` can still be `None`
  when it returns. Stop the sensors and wait for their calls before you read it or exit.
- If the session was already closing for another reason, the evidence shows that reason, and the
  abort is only logged.
- A log handler that hangs can delay the return of `abort`, but the session is already closed.
- A close also waits, to be recorded, for the observations that the session had already accepted.
  Many large and hostile ones can delay the seal, but not the close.
- If writing evidence fails or is interrupted, the session closes from any state and its
  evidence stays unsealed.
- Two interruptions within the same cleanup can leave the session busy: it ignores its TTL
  and accepts only `abort`, which closes it unsealed.

Rules for code that acts on a session:

- Tell the session's own events by their source, `session`. Sensors can use neither a source that
  starts with it nor the types of those events.
- A sensor that gave no data is an event of the source `sensors`, with its name in the payload.
  Tell it by that source, not by its type. Sensors can use neither of them, nor a source that
  starts with `sensors`.
- Check `expires_at` just before acting: the TTL can run out while `authorize` is recorded.
- If `authorize` raises anything other than `TransitionRejected`, do not act, and abort the
  session: it may be left in `containing`, which the TTL does not close.
- Evidence can show an authorization or an extension whose caller was told it was rejected,
  when an abort arrived during the write. It does not prove that an action ran.

## Hunt session evidence

`EvidenceStore` (`src/bladerunner/hunt/evidence.py`) is the only writer of a session's evidence:

```
evidence/hs-<16 hex>/
  session.json          scope, TTL, mode, trigger and who opened it; written once
  events/000001.json    one file per event: seq, source, type, payload, prev_hash
                        and, for an observation, where it was accepted
  manifest.json         written only when the session closes
```

Each event carries the SHA-256 of the previous file in `prev_hash`; the first one carries that of
`session.json`, which ties the chain to its session. `manifest.json` lists the hash of every file
and the head of the chain. `HuntSession.manifest_sha256` is the hash of the manifest itself: keep a
copy outside the evidence directory. The session replaces any `detail`, `reason` or `actor` of its
own records that is not text or is over 10,000 characters with a short note.

An observation is redacted before it is stored, and other events can be stored meanwhile. Its event
says where it was accepted: `accepted_seq` (the number that the next event had then),
`accepted_order`, `accepted_at` and `accepted_state`, and `late` with `stored_state` if a transition
was stored in between. `timeline` reads the events in the order in which they happened. A request
to close that arrives while the session is already closing is recorded in `also_requested` of the
transition that closes it; once the session is closed, an abort only returns `closed`.

What `verify_evidence` detects:

| Change | Sealed session | Sealed, with the manifest hash kept elsewhere | Open session |
|---|---|---|---|
| Altering, deleting, inserting or reordering events in the middle | yes | yes | yes |
| Altering or truncating the end, or appending to it | yes | yes | no |
| Extra files, symbolic links, a folder swapped for another session's | yes | yes | yes |
| Changing the evidence and rewriting `manifest.json` | no | yes | not applicable |
| Deleting the manifest | reported as not sealed, never as intact | same | not applicable |
| Deleting the whole folder | no | yes (it does not exist) | no |

For a deleted folder, `verify_evidence` on the missing path does report a problem; the "no" means
that nothing tells you the session ever existed.

It detects partial changes. It does not make the evidence tamper-proof: signing (TASK-015) and an
external store (TASK-031) cover the rest.

Secrets are replaced by a fingerprint before anything is written: pydantic `SecretStr` values,
values under sensitive keys (`password`, `token`, `api_key`, `authorization`, and the `name` and
`value` pairs of Kubernetes environment variables) and known patterns in free text: PEM keys, JWTs,
`Bearer` tokens, the tokens of common services (AWS, GitHub, GitLab, Slack, Stripe, Google, OpenAI
and others), `password=`, XML tags, `.netrc` files, and credentials in URLs and in `curl -u`. Data
that cannot be serialized becomes an `unserializable` event without its content.

Known limits:

- A secret with no recognizable name or shape in free text, or the value of a short option
  such as `-p`, is not detected. Neither are Kubernetes `name` and `value` pairs written as text,
  nor a private key split into a list of lines. The docstring of `redaction.py` has more cases.
- An input with more than two million characters or 200,000 values is not stored: it is measured
  first, only up to those limits, and replaced by `[evidence lost: input over limit, ...]` with the
  fingerprint of what was read. Characters count once per object, values each time they appear. A
  hostile agent can therefore lose a command by padding beyond the limit, and the note says so.
  The limits are provisional: TASK-023 sets them.
- A payload within those limits that expands past two million characters through references is
  stored in part: the short values first, and the beginning and the end of the long ones.
  `[evidence lost: ...]` says how much is missing. It never means that there was no activity. In
  such a payload, what YAML references repeat is written once, and the other places say
  `[repeated]` or, for a key, `[repeated key N]`.
- Data nested in more than 32 levels loses its levels, not its content, and starts with
  `[flattened from depth 32]`.
- In a text of more than 64 Ki characters, a secret of more than 8 Ki can be left partly visible.
  A private key cannot: it is looked for in the whole text first.
- An identity that looks like a secret is hidden for good, because the fingerprint key is never
  saved: `system:serviceaccount:auth:controller` loses its last part. How identities are recorded
  must be decided before TASK-015 and TASK-024.
- Redaction of observations runs one at a time, so a large hostile one delays those of other sensors.
- The evidence of a session has no size limit. A flood can fill the disk, and the failed write
  closes the session.
- On POSIX only the owner can read the evidence folders that the store creates. A root folder that
  already exists, and Windows, keep their permissions.
- A hostile agent can hide its own text by placing it after a sensitive name, so detectors must
  read events before redaction, and sensors should record the executable, process id and
  destination as separate fields.
- Files are not synced to disk: a power cut can lose the last events.
- Data in NTFS alternate streams is not detected.
- A signal handler that raises during `append` can turn an event into `unserializable`; if it
  raises during a write, the session closes but its evidence stays unsealed.
- An interrupted seal leaves `manifest.partial`, which verification reports as an unexpected file.
- A session whose `manifest_sha256` is `None` has no confirmed seal, and its evidence can be forged.
  Always pass that value to `verify_evidence`, which reports `None` as a problem.

`python examples/hunt_session_demo.py` shows the whole cycle, including a changed copy being caught.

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
