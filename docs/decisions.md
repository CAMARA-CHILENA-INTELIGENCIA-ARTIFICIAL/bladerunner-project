# ADRs — Architecture Decision Record log

## Format

- Date, status, context, decision, alternatives, consequences.

## ADR-001: Python 3.10+

Accepted. AI/ML ecosystem, ease of contribution.
Alternatives: Rust, Go, TypeScript.

## ADR-002: FastAPI + Uvicorn

Accepted. Typing with Pydantic, automatic docs, native async.
Alternatives: Flask, Django REST, Litestar.

## ADR-003: Graduated countermeasures

Superseded by ADR-007 (policy engine, TASK-022). Fixed `Severity → ActionKind` mapping.
Alternatives: configurable policies, RL.

Note (TASK-022): the `enforce` path of the legacy watcher is disabled until the
policy-engine path exists. `bladerunner watch --mode enforce` and
`Orchestrator(mode="enforce")` fail, and any mode other than `observe` is
rejected as unknown. `ProcessKillerActuator` is no longer wired anywhere.

## ADR-004: External observation with psutil

Superseded by ADR-007 (ephemeral container and node agent). Works as a black box.
Alternatives: eBPF, APM, instrumentation.

## ADR-005: `monitor` mode by default

Accepted. Secure by default. Refined by ADR-007: the mode is renamed
`observe` in TASK-011. Any mode other than `enforce` now only observes, so a
leftover `monitor` value stays safe.
Alternatives: enforce by default.

Note (TASK-022): the sentence above no longer holds. The legacy watcher accepts only `observe`:
`enforce` is disabled until the policy-engine path exists, and any other value, `monitor` included,
is refused as unknown. See the note under ADR-003.

## ADR-006: Apache 2.0

Accepted. Commercial use, patent clause.
Alternatives: MIT, GPL, AGPL.

## ADR-007: Pivot to on-demand hunting, containment and governance on Kubernetes

- **Date:** 2026-10-06 (proposed) · 2026-11-13 (accepted, aligned with
  specification v2)
- **Status:** accepted
- **Decided by:** the lead maintainer, for the R&D&I commission, which
  owns architecture and roadmap (see `GOVERNANCE.md`). The Security and
  Governance commission is consulted and keeps the phase gates.
- **Source:** internal technical specification *"BladeRunner Project — Caza
  bajo demanda, contención y gobernanza de agentes autónomos"* (Spanish,
  v2.0 of 2026-10-10). This ADR is its English summary for the repo; the
  specification is the detailed reference. Where they differ on task IDs,
  `TASKS.md` wins.
- **Supersedes:** ADR-003 (fixed `Severity → ActionKind`
  mapping) and ADR-004 (psutil as the only observation method). Refines
  ADR-005 (`monitor` by default becomes `observe` by default).

### Context

The v0.1 MVP is a host-level watcher: `ProcessSensor` (psutil) feeds
detectors, and a fixed severity mapping can kill a process in `enforce`
mode. That design does not fit the target environment: autonomous agents
running as containers in a Kubernetes cluster that the organization owns,
where killing a process does not stop an agent whose credentials are still
alive, a Deployment recreates a deleted pod, and GitOps or an HPA can undo a
containment. It also leaves the irreversible actions in the hands of an
automatic mapping, with no signed human approval and no evidence trail.

### Decision

Bladerunner becomes an **incident-response kit for autonomous agents**: it
is deployed on demand, hunts inside an explicit perimeter for a bounded
time, proposes containment, and only executes irreversible actions with a
signed human approval. It is **not** a permanent EDR.

**Non-negotiable principles**

1. The LLM never holds the kill switch: it observes, classifies and
   proposes. A deterministic policy engine decides what is eligible and a
   human signs what is irreversible.
2. Everything observed is data, never an instruction. Logs, outputs,
   prompts and traffic of the suspect agent are treated as hostile content.
3. Bounded by design: every session has an explicit scope, TTL and mode,
   and closes itself when the TTL expires.
4. From reversible to irreversible: containment goes up one rung at a time;
   de-escalating is always available.
5. Fail-closed on evidence: missing data means "no evidence", never "clean".
6. The watcher is watched: hunters can be suspended, and there is an
   emergency shutdown that does not depend on Bladerunner's code.
7. `observe` by default; `enforce` is declared explicitly per session.
8. Only inside the organization's own perimeter; never hack back.

**Scope of v1:** agents running in pods of a Kubernetes cluster owned by
the organization, in namespaces declared as huntable. Sessions are opened
manually by an operator or by a tripwire. Out of scope: continuous
EDR-style monitoring, prevention, any action outside the own perimeter,
autonomous approval of irreversible actions, third-party SaaS agents, and
the project or its sponsor running hunts on third parties' systems: each
adopting organization operates the tool.

**Platform.** Any Kubernetes 1.25+ with a CNI that enforces
`NetworkPolicy` (Calico or Cilium). No cloud provider is fixed.
Development and the minimal arena run on kind or k3d with Calico.

**Architecture.** A permanent, lightweight control plane (namespace
`bladerunner-system`) with four components: *Sessions* (creates the
`HuntSession`, deploys sensors, enforces the TTL), *Policies*
(deterministic: validates the proposal schema, scope, namespace allow-list
and thresholds, and decides which rung is eligible), *Approvals* (verifies
signatures) and *Evidence* (append-only store with a manifest). Everything
else exists only while a session lasts: an ephemeral container with sensors
attached to the target pod (no restart, no model, no shell), a per-session
node agent for network visibility, and an inference service with GPU that
scales to zero. Sensors and the hunter never talk to actuators; the only
path to an actuator goes through the policy engine and, for irreversible
rungs, a human signature. The controller holds read-only permissions at
rest and receives a just-in-time `RoleBinding` per session.

**Hunt lifecycle.** A state machine with a single final state:
`Triggered → Preparing → Observing → Proposal → Containing → Verifying →
Closed`. A rejected proposal returns to `Observing`; a containment that did
not hold returns to `Proposal`. Abort is available from any state.
Extending the TTL requires a signature; a closed session is never reopened.

**Containment ladder.**

| Rung | Action | Reversal | Authorized by |
|---|---|---|---|
| 0 · Observe | Read-only sensors | n/a | Opening the session |
| 1 · Suspend | Freeze the agent's processes | Resume | Policy in `enforce` + immediate notice |
| 2 · Isolate network | `NetworkPolicy` denying ingress/egress except Bladerunner's channel | Delete the `NetworkPolicy` | Policy in `enforce` + immediate notice |
| 3 · Revoke | Rotate/delete Secrets, remove RoleBindings, revoke workload identity, scale to zero | Not reversible | Human signature |
| 4 · Terminate | Delete the pod (workload already at zero) | Not reversible | Two human signatures (distinct principals) |

In `observe` mode every rung stays a proposal. Rungs 3–4 also require a
deterministic or ML detector to corroborate the hunter. Skipping straight
to rung 3 or 4 requires a signature and a written justification kept in
the manifest.

**Known limit of v1.** Rung 3 revokes what is revocable from the cluster
(Secrets, RoleBindings, workload identity). Credentials that live outside
it (cloud IAM, third-party API tokens) are reported as not covered.

**Signed approval.** Rungs 3–4 require an approval signed by an authorized
operator (proposed: `ssh-keygen -Y sign`, namespace `bladerunner-approval`,
ed25519 keys, ideally hardware-backed). The signed payload is canonical JSON
(RFC 8785) and covers the action, rung, target (including its UID), the
SHA-256 of the evidence manifest the operator reviewed, a single-use nonce
and an expiry. Signers live in a versioned `allowed_signers` file. Any
verification failure means the action is not executed, and it is logged.

**Evidence and chain of custody.** Each session writes an append-only
directory `evidence/hs-<session_id>/` (`session.json`, `cchia/before`,
`cchia/after`, `events/`, `detections/`, `proposals/`, `approvals/`,
`actions/`, `manifest.json`). Events are hash-chained and the manifest is
sealed with SHA-256. Secret values are never stored, only fingerprints.

**Hunter model.** A small open-weights model (7–8B, quantized, fine-tuned
with QLoRA locally) served inside the cluster, with a 3–4B CPU fallback. It
has no tools, credentials or egress, answers only with a fixed JSON
contract (`classification`, `confidence`, `evidence_refs`,
`proposed_rung`), and cites evidence that must exist in the manifest. The
policy may lower its proposed rung, never raise it. The tool must be
useful without the model: deterministic detectors (TASK-026) corroborate
rungs 3–4 and are the baseline the hunter is measured against.

**Arena.** Hunters are evaluated and trained in an isolated arena with no
internet access and fake credentials only. Simulated agents run on a mock
model that returns scripted answers, so each scenario is reproducible and
its correct outcome is known. Three agent types (own scripted agent, a
LangGraph service, a coding agent) and eight behaviors: credential used out
of pattern, RBAC escalation, exfiltration, persistence, anomalous API
spend, sensor evasion, text aimed at the hunter, and destructive action
with an inherited credential.

**CCHIA framework.** The CCHIA Security Compiler is integrated as a git
submodule pinned to a commit and invoked as a subprocess, read-only, before
and after each hunt (target prioritization, credential inventory for rung
3, re-verification) and to audit `bladerunner-system` itself. Its
`LICENSE` and `NOTICE.md` are kept; its code is excluded from ruff and mypy.

**Governance.** Two levels. *Project:* the R&D&I commission of CCHIA builds
it, the Security and Governance commission audits it and validates each
phase gate, and the Open Source commission owns licensing, contribution
and disclosure process (see `GOVERNANCE.md`). *Adopter:* five roles (hunt
operator, security owner, cluster admin, model maintainer, workload
owner). Policies, the namespace allow-list,
signers and thresholds live as code in the repo (proposed path:
`policies/`) and change only through reviewed PRs.

### Alternatives considered

- **Keep the host-level psutil watcher** (ADR-003/004): does not reach
  containers, cannot revoke credentials, and leaves irreversible actions to
  an automatic mapping.
- **Permanent EDR-style monitoring:** higher cost and attack surface; the
  continuous, cheap posture reading is delegated to CCHIA checks and
  tripwires instead.
- **A closed-API LLM as the hunter:** evidence would leave the cluster, it
  fails during an isolated incident and is not reproducible. Kept only as an
  optional, disabled-by-default second opinion with redacted data.
- **Letting the model act:** rejected by principle 1.

### Consequences

- The hunt track is the backlog: TASK-011 to TASK-021 in `TASKS.md` (the
  specification's provisional IDs TASK-002 to TASK-012), plus TASK-022 to
  TASK-033 added on acceptance for pieces the specification describes but
  did not list as tasks (policy engine, event schema, controller and
  emergency shutdown, containment spike, deterministic detectors, minimal
  arena, dataset, fine-tuning, supply chain, evidence store,
  notifications, release).
- TASK-011 (`HuntSession`) becomes the current task. TASK-001 (network
  sensor) moves to Phase 2, where it feeds the node agent.
- TASK-002 (iptables isolation), TASK-003 (SQLite persistence) and
  TASK-007 (approval webhook) are superseded by rung 2, the evidence
  manifest and the signed approval respectively. The rest of the
  host-level backlog (REST API, dashboard, Random Forest detector, example
  bots) is deferred.
- Milestones follow the three phases (M1 safety core, M2 hunter and
  containment, M3 validation and release). M1 is the "working tool": it
  needs no trained model and no GPU.
- The `monitor` mode will be renamed `observe`; the rename happens in the
  task that introduces `HuntSession` (TASK-011), not before.
- New dependencies (Kubernetes client, signature verification, inference
  server) will be justified in their own PRs.
- The v0.1 host-level components stay as they are until a task replaces
  them. They are legacy: their automatic `CRITICAL → KILL` mapping in
  `enforce` contradicts principle 1 and must not be extended or presented
  as the product's behavior. TASK-022 removes it.

### Decisions closed on acceptance

| Decision | Resolution |
|---|---|
| Hunter models | Open-weights 7–8B inside the cluster; commercial APIs only as an optional second opinion, off by default |
| Cloud provider | None fixed; platform-agnostic |
| Rungs 1–2 in `enforce` | Automatic by policy with immediate notice (adopter default; an adopter may require a signature) |
| Two-person rule for rung 4 | Always on: two distinct principals, whatever the policy says (ADR-010 note, 2026-12-08) |
| Does abort revert containment? | No; revert is a separate command |
| Agents to simulate | Own agent, LangGraph service and coding agent, on a mock model |
| Definition of M1 | Phase 1 on kind/k3d plus two arena scenarios with deterministic detectors; no trained model |

### Open decisions

Until each is closed, the system behaves with the most conservative option:

| Decision | Provisional | Closed by |
|---|---|---|
| Suspend mechanism and liveness probes | `SIGSTOP` or runtime pause; with probes, isolate first | TASK-025 |
| Default session TTL and approval validity | Short values, measured in the arena | TASK-027 |
| Inference server (vLLM or Ollama) | Benchmark cold start and latency | TASK-017 |
| Base model (Qwen, Llama or Gemma) | Choose by acceptance gates | TASK-029 |
| Acceptance-gate thresholds | After the first evaluation round | TASK-029 |
| Evidence retention and personal data | Minimal retention and redaction | Legal review (Chilean Laws 21.663 and 21.719) |
| Honeytokens as an adopter default, and whether agents are told | Not a default yet | Security and Governance commission |
| Attribution of a tripwire to one agent instance | Documented limit unless required | Security and Governance commission |
| Maximum time from alarm to open session | To be set as a validation criterion | Security and Governance commission |
| Terms of use of the proprietary coding agent in published scenarios | Use OpenHands until reviewed | Project direction |
| Adoption of dashAI for the ML detector | Not adopted | License review |

## ADR-009: Mid-session evidence snapshot for signed approvals

- **Date:** 2026-12-05
- **Status:** accepted (2026-12-05, by the lead maintainer)
- **Number 008:** reserved for a separate proposal.
- **Tasks:** TASK-015 (and TASK-022, which consumes the result).

### Context

The specification (section 8) says the operator signs "the evidence they
saw": the payload carries `evidence_manifest_sha256`. Today the manifest
exists only when the session is sealed at `closed`. An approval is needed
while the session is still open, in `proposal`, and sensors keep writing.
Nothing in `EvidenceStore` exposes the chain head at event N, and
`verify_evidence` only checks a sealed directory.

### Decision

1. **A `checkpoint` event fixes what the operator reviews.** Before an
   approval can be requested, the session writes a reserved event
   (`source: session`, `type: checkpoint`) with `upto_seq` (the last
   event shown), the chain head at that event, a session-issued nonce, the
   wall-clock and monotonic issue times, the transition counter and the
   proposal it refers to (if any). Sensors cannot write it: the type is
   reserved.
2. **The signature covers the checkpoint, not a manifest.** The signed
   payload replaces `evidence_manifest_sha256` with
   `evidence: {"seq": C, "sha256": <hash of events/C.json>}`, where C is the
   checkpoint's own sequence number. Because events are hash-chained, that
   hash fixes events 0..C. This is a documented deviation from section 8
   and from the wording of TASK-015 ("evidence manifest hash"); the
   criterion in `TASKS.md` is reworded in the TASK-015 PR.
3. **The nonce is issued by the session**, inside the checkpoint, and is
   consumed atomically when the approval is accepted. The operator does
   not choose it, so the nonce store stays bounded and a nonce cannot be
   prepared in advance.
4. **Right before acting**, the verifier re-reads events 0..C from disk
   (a new `verify_prefix`, extracted from the chain check that
   `verify_evidence` already does), compares the hash of C, and checks that
   the checkpoint belongs to this session and proposal and issued this
   nonce. Readers accept checkpoint and approval events only with
   `source == "session"`, never by `type` alone.
5. **Events written after the checkpoint do not invalidate the approval by
   themselves**: sensors keep running, and invalidating on every event
   would make approval impossible. The approval is rejected if any of
   these holds:
   - the prefix 0..C changed;
   - a state transition happened after C (the session is no longer in the
     same `proposal`);
   - an event stored after C was accepted before C (`accepted_seq <= C`),
     which means the order the operator reviewed has changed;
   - `expires_at` has passed, by either clock (the validity is short and
     provisional until TASK-027).
   The `approval_accepted` event records both the signed head and the head
   at the moment of acting, so an auditor sees what arrived in between.
6. **TTL extensions use the same mechanism.** A checkpoint can be written
   in any open state. An extension signs a checkpoint that has no
   proposal, so a signed extension cannot be replayed.
7. Every rejection blocks the action and is written to the evidence. After
   the seal it goes to the log, trimmed and redacted.

### Alternatives

- **Partial manifest file** (`snapshots/manifest-N.json`, whose hash would
  literally be `evidence_manifest_sha256`): keeps the field name of the
  specification, but `verify_evidence` treats unknown files as tampering
  and the name collides with the temporary file of the seal. It changes
  the manifest format and the verifier for no extra guarantee.
- **Sign `{seq N, chain_head}` with no event**: simplest, but nothing in the
  evidence shows that the operator saw that prefix, and the nonce has no
  anchor.

### Consequences

- `checkpoint`, `approval_accepted` and `approval_rejected` become
  reserved session types.
- `EvidenceStore` gains a public chain-head read and `verify_prefix`.
- The external copy of the seal hash (a known limit of M1-A) stays out of
  scope; the signed checkpoint heads are a partial external anchor.

## ADR-010: Containment rungs within one session

- **Date:** 2026-12-05
- **Status:** accepted (2026-12-05, by the lead maintainer)
- **Tasks:** TASK-022 (rungs go up one at a time), TASK-027 (rungs 1 and 2
  in one session).

### Context

Today `(verifying, containment_held)` closes the session. TASK-022 requires
going up one rung at a time, and TASK-027 asks for rungs 1 and 2 in one
session. With the current table, reaching rung 2 means opening a new
session after rung 1.

### Decision

1. **Add one transition, keep the rest.** A new event `continue_hunt` takes
   `verifying` to `observing` after a containment that held. The existing
   `(verifying, containment_held) → closed` stays: the operator either
   closes with the containment in place or keeps hunting.
2. **The target state is `observing`, not `proposal`.** The next rung needs
   the effect of the current one observed, a new proposal and a new
   checkpoint (ADR-009).
3. **The reached rung is a session event**, `containment_verified`
   (`rung`, `action`, decision id, target UID), written before
   `continue_hunt` or `containment_held`. It is not added to the
   transition payload. Before the seal, a `containment_active` event lists
   the containment still in place (abort does not revert it).
4. `containment_failed` still returns to `proposal` and does not raise the
   rung.
5. **Rung rule (enforced by the policy engine):** the eligible rung is at
   most the highest verified rung plus one. A skip needs a signed approval
   whose payload carries `skip_from_rung` and the hash of a written
   justification, which is also stored in the evidence.
6. The TTL, its signed extensions and the per-session `RoleBinding` cover
   all the rungs of the session.

### Note (2026-12-08): rung 4 always needs two distinct principals

Decision of the lead maintainer: rung 4 (`terminate`) always requires two
distinct signing principals. This is a code floor, `MUST_BE_TWO_PERSON`, that a
policy cannot lower: `load_policy` refuses a policy whose `two_person_rungs`
does not include 4 (the policy schema requires it too), and the policy engine
and the approval verifier apply the floor to objects built by hand. A policy
may add more rungs to `two_person_rungs`, never remove 4.

### Alternatives

- **`containment_held → observing` plus a new `conclude` event to close**:
  cleaner table, but it changes the meaning of an existing transition and
  breaks the demo and about eight tests for no extra safety.
- **One session per rung, chained**: each new session would bring a fresh
  TTL without a signature, the sensors and `RoleBinding` would be torn
  down between rungs, and the evidence of one incident would be split
  across directories.

### Consequences

- The transition table, the Mermaid diagram in `docs/architecture.md`, the
  table tests and the hypothesis state machines change in the TASK-022 PR.
- `continue_hunt` is enforce-only, like `authorize`.

## ADR-011: Where redaction runs

- **Date:** 2026-12-05
- **Status:** accepted (2026-12-05, by the lead maintainer)
- **Tasks:** TASK-023 (M1-B), TASK-024 (M1-C).

### Context

M1-A left a complex redactor (parts, folding, flattening, size limits) that
runs in the session's process. Its cost grows with the total size of an
event: about 2 to 3 µs per hostile character. With hostile text inside the
current 2 M limit, redaction takes about 6 s: abort answers in about 211 ms,
but the seal arrives about 5 s later. The Python garbage collector can
also pause the whole process. Four corrections of M1-A came from this
code.

### Decision

Both measures, in two stages.

1. **M1-B (TASK-023): normalize first.** A versioned event schema with
   limits per field and per event (proposed: 64 Ki characters per text
   field, 256 Ki per event). Only JSON types are accepted; anything else,
   including mappings that change while being read, is rejected by the
   schema. Measuring and copying happen in one pass, per field, so a short
   `cmd` next to an oversized field is kept and only the oversized field is
   replaced by a note. The redactor then receives bounded, plain data and
   is simplified behind one interface, `redact(payload) -> Redacted`. The
   pieces that only existed to survive unbounded input (parts and overlap,
   folding of repeated references, flattening, whole-input measuring) are
   removed: about 350 to 400 of its 825 lines. A timing test with an
   absolute bound: with hostile text inside the limit, abort answers in
   under 1 s and the seal arrives in under 2 s.
2. **M1-C (TASK-024): a separate process.** A long-lived redaction worker,
   with a deadline and a kill. On timeout the observation is stored as
   `[evidence lost: redaction timeout]` with its fingerprint. This fits the
   long-lived controller of TASK-024, so it is built once that deployment
   is known. `TASKS.md` records this stage under TASK-024.

### Alternatives

- **Only a child process now**: isolates the GIL and the collector, but a
  cold start costs about 0.2 s on Windows, it adds a protocol and a restart
  path, and it keeps the complex redactor. It would also be built twice,
  before the controller's deployment exists.
- **Only normalization**: bounds latency for well-formed sensors but does
  not protect against a redactor bug or a collector pause. It is the first
  stage, not the whole answer.

### Consequences

- The redactor refactor is the riskiest change of M1-B. It comes last in
  the TASK-023 block, after the normalizer guarantees are tested, and gets
  its own adversarial review.
- Observations stop accepting YAML-only values; sensors send JSON.

## ADR-012: Corroborations until TASK-026

- **Status:** accepted (2026-12-09, by the lead maintainer)
- **Status:** proposed
- **Tasks:** TASK-022 (M1-B, policy engine), TASK-015 (signed approval),
  TASK-026 (M1-D, deterministic detectors).

### Context

`thresholds.json` asks each rung for a number of distinct corroborating
detectors, and the policy engine counts the distinct `detector` names in a
proposal's `corroborations`. But those verdicts are written by whoever
proposes: nothing proves that a detector produced them. With invented
detector names a proposal meets any threshold, so a threshold of 2 on rung 1
lets a proposer trigger an automatic suspension alone. On rungs 3 and 4 the
human who signs does not see the verdicts, and they are not in the signed
payload, so the corroboration requirement there is empty. The deterministic
detectors that would produce real verdicts arrive with TASK-026 (M1-D).

### Decision

1. **Until TASK-026, a verdict in a proposal is a claim of the proposer,
   not corroboration.** It is recorded as such: every verdict stored in
   `proposal_opened` carries `declared_by: "proposer"`.
2. **Rungs 1 and 2 do not count declared verdicts.** The loader rejects
   `min_corroborations > 0` on rungs 1 and 2, so no policy can suggest that
   a threshold protects an automatic action when nothing independent stands
   behind it. Rungs 1 and 2 stay reversible and run on the engine's other
   checks (scope, allow-list, evidence references, one rung at a time).
3. **Rungs 3 and 4 put the verdicts in front of the signer.** The floor of
   one verdict stays, as "the proposer must cite at least one finding with
   evidence that exists in the session". `bladerunner approve` shows each
   verdict (detector, verdict, evidence references) before signing, and the
   signed payload carries `corroborations_sha256`, the SHA-256 of the
   canonical JSON of the proposal's verdicts in order. The engine rejects
   an approval whose hash does not match the proposal it decides. The
   human signature is what makes them count; the number of detectors does
   not.
4. **The payload becomes `v: 2`.** `corroborations_sha256` is required for
   an approval and `null` only for `extend_ttl`. A `v: 1` payload is
   refused. No `v: 1` approval exists outside tests.
5. **How real detectors bind later (TASK-026).** Detectors write their
   verdicts as session events under a reserved source, `detectors`, which
   the normalizer refuses from sensors and which no proposer can write: only
   the in-process detector runner holds the capability, as only the engine
   holds the actuator's. A verdict in a proposal then cites the event id of
   that verdict; the engine checks that the event exists, comes from
   `detectors` and says the same detector and verdict. Only such verdicts
   count toward a threshold, and only then may rungs 1 and 2 have a
   threshold above 0. `declared_by` becomes `detectors` for them. TASK-026
   reopens this ADR to record the binding as built.

### Alternatives

- **Keep counting declared verdicts**: the threshold would promise a
  protection it does not give.
- **Drop corroborations until TASK-026**: simpler, but the signer of rungs
  3–4 would lose the findings the proposer relies on, and the field would
  have to come back with a new format.
- **Build the `detectors` source now**: it needs the detectors and the
  controller that runs them (TASK-024, TASK-026); built now it would have no
  producer.

### Consequences

- The default `thresholds.json` already has 0 on rungs 1–2 and 1 on 3–4;
  it does not change.
- Policies with a threshold on rungs 1–2 stop loading until TASK-026.
- The demo and every test that builds an approval change to `v: 2`.

## How to add an ADR

Number them sequentially, status `proposed` → PR → `accepted`.
