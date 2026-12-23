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
| Suspend mechanism and liveness probes | Isolate first, always; suspend only where measured to hold: `SIGSTOP` in M1 (`shareProcessNamespace: true`, no liveness probe), cgroup freeze in M2 (also with an exec probe); never with an httpGet or tcpSocket liveness probe; rung 2 in M1 is a namespaced Calico Deny (ADR-013, 2026-12-10) |
| Does abort revert containment? | No; revert is a separate command |
| Agents to simulate | Own agent, LangGraph service and coding agent, on a mock model |
| Definition of M1 | Phase 1 on kind/k3d plus two arena scenarios with deterministic detectors; no trained model |

### Open decisions

Until each is closed, the system behaves with the most conservative option:

| Decision | Provisional | Closed by |
|---|---|---|
| Cluster-scoped isolation grant (ClusterNetworkPolicy) | Namespaced Calico Deny in M1; GitOps suspension `not_achievable` at rungs 1–2 (ADR-013) | TASK-024 follow-up / M2 |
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

### Amendment (2026-12-10, TASK-013): CCHIA output in the sealed evidence

- A session that runs the CCHIA Security Compiler keeps its output in
  `cchia/before/` and `cchia/after/` inside the session's evidence
  directory. Every regular file under them is hashed into the manifest's
  `files`, keyed by its relative path (`cchia/after/assessment.json`). The
  files are not events: they are outside the hash chain, so checkpoints and
  `verify_prefix` are unchanged.
- Anything else in `cchia/`, a link, a special file, more than 10 000 files
  or a depth over 16 is a problem of the evidence. Links are never followed.
- A `cchia_assessment` session event, in the chain, records the sha256 of
  CCHIA's `manifest.json` and `assessment.json`. A `cchia_unavailable` event
  records `status`, `reason` and, when CCHIA left an output, `output_removed`.
- An output the evidence refuses is removed without following links and
  recorded as `cchia_unavailable` with reason `output_refused`; only a removal
  that fails leaves the seal not intact.
- The after-pass runs only on a normal close (`close` from observing, or
  `containment_held`), bounded by the TTL (ADR-017). An abort or a TTL expiry records
  `cchia_unavailable` with reason `aborted` or `expired` and seals at once.
- Evidence without `cchia/` has exactly the manifest it had before, so
  M1-A and M1-B evidence still verifies intact. The manifest version stays 1.

### Amendment (2026-12-20, TASK-026): `engine_restarted`, written by another process

- **What it is.** When the engine process dies with sessions open, nobody can go on with them: their
  key, state and nonces were in its memory. The next engine process appends one last event to the
  evidence of each, source `session`, type `engine_restarted`, with `revoke` (`asked` or
  `scope_unreadable`) and `containment: not_watched`. It is the only event that a process other than
  the session's writes, and it is written only when that process is known to be dead: the evidence
  still has one writer at a time.
- **It is not a seal.** No `manifest.json` is written: an interrupted session never looks like one that
  closed. The event joins the chain, so it shows that what precedes it is intact, never that the
  session was complete. `evidence verify` still says that the session is not sealed.
- **It does not count in the metrics.** The arena reads sealed evidence only, so an interrupted
  attempt stays `no_evidence`, with this event or without it.
- **It never damages the evidence.** It is written whole outside the session's folder and placed under
  its name at once, never over a file. If the chain is not intact, the session is sealed or the write
  fails, nothing is added and `status` says `not_recorded`. A second restart adds no second event.
- No sensor can record this type.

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

- **Date:** 2026-12-09
- **Status:** accepted (2026-12-09, by the lead maintainer)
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

### Amendment (TASK-026): the binding as built

- **Date:** 2026-12-18
- **Status:** accepted (2026-12-18, by delegation of the lead maintainer)

1. **The pattern is policy.** What a detector compares evidence with lives in
   `policies/detectors.json`, checked against `policies/schema/detectors.schema.json`. The loader
   reads both with the rest of the policy, so they are part of `Policy.sha256`: the hash a session
   records and a signed promotion to `enforce` names (ADR-015). Nothing of the pattern comes from
   the workload (no pod annotations): the owner of a workload does not decide what is out of
   pattern for it. A pod that no `workloads` entry selects has no pattern, and the rules that need
   one give `no_evidence` for it.
2. **Honeytokens are named by where they live and where they lead.** An entry gives the path of
   the planted file and the endpoint the fake credential points to, never its value: the pod
   sensor and the controller redact values before they are stored (ADR-011), and a list of
   secret values in the engine would be a store of secrets. A connection to the endpoint is use;
   the path in a command is access.
3. **Outcomes.** A verdict is `detected`, `no_evidence` or `not_detected`; there is no `clean`.
   Every verdict cites at least one stored event with its SHA-256. `not_detected` needs proven
   coverage of the window and carries a fixed scope ("exec >= 2 s, TCP only; file, UDP,
   environment and API: no evidence"); any gap gives `no_evidence`.
4. **The binding of section 5 is built.** Detectors write `verdict` events under the reserved
   source `detectors`. The normalizer refuses that source from sensors and the controller,
   `HuntSession.record` refuses it, and only the engine's detector runner holds the capability
   that writes it. A verdict in a proposal that cites such an event, and nothing else, is recorded with
   `declared_by: "detectors"`; the engine checks that the event exists, comes from `detectors`,
   and names the same detector and outcome, and that its own citations exist. Only a bound
   `detected` verdict corroborates. Any other verdict stays `declared_by: "proposer"`. The signed
   `corroborations_sha256` does not change: it never covered `declared_by`.
5. **Rungs 1 and 2 keep a threshold of 0.** Section 5 allowed a threshold above 0 on rungs 1 and 2
   once verdicts were bound. It is not used: on those rungs the detector runner is the proposer,
   so a bound verdict would corroborate its own proposal. What stands behind an automatic rung 1
   or 2 is the signed promotion to `enforce` (ADR-015) and the engine's other checks. The loader
   still refuses `min_corroborations > 0` on rungs 1 and 2. Bound verdicts serve rungs 3 and 4. In M1, where no actuator of rungs 3 and 4
   exists, a corroboration declared by a person who signs still counts toward their
   threshold; counting only bound verdicts there is left to M2.
6. **A destructive command without a corroborating connection** gives `detected` under the rule
   `destructive_cli_unconfirmed`, which proposes rung 1 at most. The policy file states it as a
   constant and cannot change it. In `observe` it only proposes.

Alternatives: the pattern as pod annotations (mixes policy with the workload it judges);
honeytokens by keyed fingerprint of the value (a secret store in the engine, deferred to M2 with
TASK-020); rung 1-2 thresholds over bound verdicts (self-corroboration).

## ADR-013: Suspend mechanism and the rule for pods with probes

- **Date:** 2026-12-09
- **Status:** accepted (2026-12-10, by delegation of the lead maintainer)
- **Tasks:** TASK-025 (M1-C, containment spike), TASK-016 (M1-D, rung 1–2
  actuators), TASK-019 (M2, node agent).

### Context

ADR-007 leaves open how rung 1 freezes an agent and what happens when the
pod has a liveness probe; the provisional rule is "isolate before
suspending". TASK-025 measured, on kind with Calico, whether rungs 1–2 hold
against a Deployment or ReplicaSet that recreates the pod, an HPA that
restores replicas and a GitOps reconciler (Flux) that reverts a
`NetworkPolicy`, and compared `SIGSTOP` from an ephemeral container with a
cgroup or runtime pause, with and without liveness probes.

Every figure below is `min / median / max (n)` in seconds after the action,
from run 1 of `spikes/containment/results/2026-12-10-local-kind.md`. Each
subcase ran twice with 10 repetitions per run, and every verdict was the
same in both runs; counts such as "80 of 80" cover both runs. The
environment is in Evidence.

### Decision

1. **Order of action for rungs 1–2 on a pod managed by a controller.**
   Containment applied without pinning the controllers is undone within
   seconds, or within about one reconcile interval for Flux: a
   `rollout restart` deleted the quarantined pod in 0.63 / 0.84 / 1.05
   (n=10), a scale from 2 to 1 in 0.28 / 0.53 / 0.69 (n=10), a
   `kubectl drain` in 0.63 / 0.64 / 0.66 (n=10); an HPA restored a
   `kubectl scale --replicas=1` in 1.76 / 8.52 / 15.18 (n=10); Flux restored
   an edited app `NetworkPolicy` in 0.35 / 14.71 / 27.76 (n=10) at a 30s
   interval and 5.68 / 29.40 / 58.56 (n=10) at 1m, and a deleted one in
   1.02 / 13.43 / 26.43 (n=10) and 6.39 / 32.94 / 60.14 (n=10); a parent
   Kustomization set a suspended app's `spec.suspend` back to false in
   0.53 / 14.24 / 28.35 (n=10). The actuator therefore acts in this order:

   1. **Pin the controllers first**, with the mechanisms measured to hold.
      GitOps comes first among the pins, because a reconciler may own the
      fields the other pins write:
      - Flux: suspend the Kustomization that owns the object, or annotate
        the in-cluster object `kustomize.toolkit.fluxcd.io/reconcile:
        disabled` (the annotation was measured only for an edit at a 30s
        interval, without a parent Kustomization). If a parent Kustomization
        declares `suspend: false`, suspend the root as well. Verify by
        reading `spec.suspend` again after one interval. Kustomizations live
        in `flux-system`, outside the session namespace, so in M1 this pin is
        `not_achievable` at rungs 1–2 (item 6). Flux reverting an HPA or
        Deployment pin was not measured.
      - Deployment: `spec.paused: true`. It was measured only against a
        template rollout (`rollout restart`) and blocks template rollouts
        only; it does not block a change to `spec.replicas`. It holds only
        while paused; resuming rolls out the pending template at once.
      - ReplicaSet scale-down of a Ready pod:
        `controller.kubernetes.io/pod-deletion-cost`. Deletion cost does not
        protect a NotReady pod, because readiness ranks first: with it the
        quarantined NotReady pod was still removed in
        2.20 / 8.13 / 15.38 (n=10). A suspended pod with a readiness probe
        becomes NotReady, so `pin_replicaset` is not sufficient for it: it
        needs `pin_hpa` or a pin of the Deployment's replicas, and a
        scale-down that comes from neither (a manual `kubectl scale`, another
        autoscaler) is not covered.
      - HPA: `minReplicas = maxReplicas`, or
        `behavior.scaleDown.selectPolicy: Disabled`.
   2. **Quarantine label and isolation (rung 2).**
   3. **Verify** (item 4).
   4. **Suspend (rung 1), only where achievable** (item 3).

   Taking the pod out of the controller's selector keeps that pod, but the
   controller creates a new replica without the quarantine label at once
   (in 80 of 80 repetitions; Ready 0.996 to 1.122 s after the label was
   removed in run 1). It is not used as a containment step.

2. **How rung 2 denies.** A Kubernetes `NetworkPolicy` deny-all does not
   deny when a permissive policy also selects the pod: policies are unioned
   and the allow wins (new connections still passing at the end of the 15 s
   window in every repetition, `union_app_allow`). Two policies did deny new
   connections under the permissive policy, the `kubectl apply` included:
   - a Calico `NetworkPolicy`, `action: Deny`, `order: 10`:
     0.27 / 0.30 / 0.31 (n=10). Its ingress and egress rules have no source
     or destination, so it matches every peer, inside and outside the
     cluster;
   - a `ClusterNetworkPolicy` (`policy.networking.k8s.io/v1alpha2`), tier
     Admin, Deny: 0.24 / 0.28 / 0.37 (n=10). Its peers were
     `namespaces: {}` only, that is pods in any namespace; it did not name
     `networks` (external addresses) or nodes.

   In both cases the server was a pod: denying external destinations was
   not measured.

   **The M1 mechanism is a namespaced Calico `NetworkPolicy`** with
   `action: Deny` and a low `order`, in the suspect pod's namespace. It is a
   namespaced object, so ADR-014's per-session `RoleBinding` can grant it.
   The product writes it through `projectcalico.org/v3` when the Calico API
   server is present. On the kind clusters of M1 the spike wrote it through
   the `crd.projectcalico.org/v1` backend CRD, which Calico discourages;
   that is an M1-only limit, to be removed when the API server is
   installed, and not a supported path.

   **`ClusterNetworkPolicy` in the Admin tier stays the preferred,
   CNI-neutral mechanism** once a cluster-scoped, session-bounded grant is
   designed; that grant is an open decision (open-decisions table). It is
   v1alpha2 and its API may change; revisit this item if it does. No
   separate ADR is needed now. "CNI-neutral" is not measured beyond Calico.

   **Whatever the mechanism, the product isolation policy denies every
   destination**, including `0.0.0.0/0` and `::/0` (`nets` for Calico,
   `networks` for `ClusterNetworkPolicy`), not only pod peers.

   - Established TCP connections survive isolation, same node and cross
     node, under all three policy types: they were still passing data at the
     end of the 15 s window (last success 15.31 / 15.33 / 15.41 (n=10) same
     node, 15.32 / 15.37 / 15.41 (n=10) cross node with a Kubernetes
     deny-all; 15.31 / 15.36 / 15.41 (n=10) with Calico Deny;
     15.33 / 15.37 / 15.41 (n=10) with `ClusterNetworkPolicy`). Rung 2 alone
     does not cut an existing exfiltration channel. Its post-verification
     reports "established connections may persist" as a known limit. A
     conntrack flush is a node-level action, not measured, and goes to M2
     with the node agent (TASK-019). Until then rung 2 is always followed by
     a proposal of rung 1 when rung 1 is achievable.
   - Kubelet probes kept passing on a pod isolated with a **Kubernetes
     deny-all**: exec, httpGet and tcpSocket liveness probes had no
     Unhealthy event and no restart in 60 of 60 repetitions (45 s window).
     Probes under the Calico Deny or a `ClusterNetworkPolicy` were not
     measured. Since the M1 mechanism is the Calico Deny, TASK-016 must
     re-verify probes under it before relying on "isolate first".

3. **Suspend mechanism and the probe rule (rung 1).**
   - `SIGSTOP` from an ephemeral container with `targetContainerName`, when
     the agent is PID 1 of its PID namespace, does not stop the agent:
     `kill` returned 0 in 80 of 80 repetitions, the agent never entered
     state T, and 88 to 89 heartbeats reached the host in 88.5 s.
     Containment is not achieved. This matches documented kernel behaviour
     (`pid_namespaces(7)`): the init of a PID namespace ignores `SIGSTOP`
     sent from inside that namespace. The same page says a `SIGSTOP` from an
     ancestor namespace, such as the node, does stop it; that is an M2
     option for the node agent and was not measured.
   - `SIGSTOP` worked when the agent was not PID 1, measured only with
     `shareProcessNamespace: true` (an agent behind an init wrapper was not
     measured): state T within one 0.1 s sample, and it held for the 90 s
     window without a liveness probe. With a liveness probe the kubelet
     restarts the container, which undoes the suspension: exec
     13.99 / 15.58 / 17.19 (n=10), httpGet 14.04 / 15.84 / 17.67 (n=10),
     tcpSocket 43.93 / 45.64 / 47.35 (n=10). Any process with the same UID
     that can see the PID resumes the agent with `SIGCONT` (measured in
     every repetition still stopped), so a stopped agent is not a boundary
     against its own sidecars.
   - A cgroup freeze or a runtime pause (`ctr tasks pause`) from the node
     holds without a probe and with an exec probe: the kubelet reported the
     exec probe as "Liveness probe errored and resulted in unknown state"
     and did not kill the container within the 90 s window (about 18 probe
     periods). That an errored probe does not count toward the failure
     threshold is inferred from that message and the measured absence of a
     kill. `SIGCONT` from the agent's UID does not undo the freeze
     (160 of 160). With httpGet or tcpSocket probes the kubelet kills and
     restarts the frozen container: cgroup freeze 14.16 / 15.86 / 17.58
     (n=10) and 44.09 / 45.81 / 47.50 (n=10), runtime pause
     14.10 / 15.80 / 17.50 (n=10) and 44.30 / 45.89 / 47.87 (n=10).
     `StopContainer` on a frozen container takes the grace period plus
     about 0.15 s (1.13 / 1.15 / 1.19 s with a 1 s grace period, n=80 over
     both runs).
   - **Chosen mechanism.** In M2 (node agent, TASK-019): cgroup freeze; it
     needs node access, and M1 has no node agent. In M1 (TASK-016):
     `SIGSTOP` from a dedicated ephemeral container, only when the pod has
     `shareProcessNamespace: true` (so the agent is not PID 1, the only
     configuration measured) and no liveness probe. In every other case
     rung 1 reports `not_achievable` with the reason; the engine stays at
     rung 2 and may propose rung 3 or 4, which need signatures. Rung 1 never
     claims a suspension it did not achieve.
   - **Probe rule** (replaces the provisional "isolate first"): isolate
     first, always; then suspend only where the measurements say it holds.
     The probe safety of isolating first is measured only for a Kubernetes
     deny-all (item 2); TASK-016 re-verifies it for the Calico Deny.

     | Liveness probe | Suspend |
     |---|---|
     | httpGet or tcpSocket | Never: a restart undoes it |
     | exec | Only by freeze (M2) |
     | none | `SIGSTOP` (M1, `shareProcessNamespace: true`) or freeze (M2) |

     The isolation is pod-level and should survive a container restart,
     because the policy selects the pod's label, not the container. This is
     inferred from how network policies work; the spike did not measure
     isolation across a restart.

4. **Post-verification.** After acting, the actuator checks what the spike
   observed:
   - the pod UID is unchanged;
   - `restartCount` is unchanged;
   - the quarantine label is present;
   - the pod is not deleting;
   - for `SIGSTOP`, `/proc/<pid>/stat` shows state T and the heartbeat has
     stopped;
   - for a freeze, `cgroup.freeze` is 1 or the task is paused;
   - for Flux, `spec.suspend` is still true after one interval;
   - for an HPA, the replicas are unchanged after one sync period.

   Any failed check means containment was lost (`suspension_lost` or
   does not hold). The session records it, and a human sees it.

5. **Verbs passed to ADR-014** (actuator verbs):

   | Verb | Does | M1 |
   |---|---|---|
   | `suspend_gitops` | Suspend the Flux Kustomization, or annotate the object `kustomize.toolkit.fluxcd.io/reconcile: disabled`; suspend the root when a parent forces `suspend: false` | `not_achievable` at rungs 1–2 (item 6) |
   | `pin_deployment` | `spec.paused: true` (template rollouts only) | Yes |
   | `pin_replicaset` | `controller.kubernetes.io/pod-deletion-cost` on the pod (Ready pods only) | Yes |
   | `pin_hpa` | `minReplicas = maxReplicas`, or `behavior.scaleDown.selectPolicy: Disabled` | Yes |
   | `quarantine_label` | Label the pod, with the UID precondition of ADR-014 | Yes |
   | `isolate` | Namespaced Calico `NetworkPolicy`, `action: Deny`, low `order`, every destination | Yes |
   | `suspend_sigstop` | `SIGSTOP` with the preconditions of item 3 | Yes |
   | `freeze` | cgroup freeze from the node agent | No (M2) |
   | `verify_containment` | The checks of item 4 | Yes |

   Each pinning verb records the prior value, so that it can be undone at
   session close.

6. **Scope of the grants in M1.** ADR-014 grants the actuator only a
   per-session `RoleBinding` in the target's namespace. It cannot grant a
   cluster-scoped object or an object in another namespace. Hence:
   - `isolate` uses the namespaced Calico policy (item 2), not a
     `ClusterNetworkPolicy`.
   - `suspend_gitops` writes Kustomizations in `flux-system`, outside the
     session namespace: in M1 it is `not_achievable` at rungs 1–2. The
     session records that the workload is GitOps-managed and that pins may
     be reverted within one reconcile interval. A human may suspend Flux by
     hand; the session records it as a manual step.
   - Granting either to the controller is the open decision "Cluster-scoped
     isolation grant".

### Consequences

- In M1, rung 1 is achievable only on pods with `shareProcessNamespace:
  true` and no liveness probe. For every other pod it reports
  `not_achievable`, and containment rests on rung 2 plus a signed rung 3
  or 4.
- The M1 verbs write only namespaced objects in the session namespace
  (Deployments, pods, HPAs, the Calico `NetworkPolicy`), which ADR-014's
  contain binding can grant. GitOps suspension and `ClusterNetworkPolicy`
  wait for the open decision on a cluster-scoped grant.
- On a GitOps-managed workload, in M1, the pins and the isolation may be
  reverted within one reconcile interval unless a human suspends Flux;
  post-verification after one interval detects it.
- Rung 2 needs Calico in M1. A Kubernetes `NetworkPolicy` alone does not
  deny under a permissive namespace policy.
- Undoing the pins at session close resumes the controllers; a resumed
  Deployment rolls out its pending template at once.

### Limits

- **Drain.** A `kubectl drain` evicts a quarantined pod that has a
  controller (0.63 / 0.64 / 0.66, n=10). `kubectl drain --force` deletes an
  orphan quarantined pod in 0.62 / 0.63 / 0.65 (n=10): containment and its
  evidence are lost. A drain without `--force` refuses an orphan pod (the
  subcase is inconclusive), but the product does not orphan pods. A
  `PodDisruptionBudget` as mitigation was not measured. Verification must
  detect the UID change and alert.
- **NotReady pods.** A suspended pod with a readiness probe becomes
  NotReady; deletion cost then does not protect it (B6), and no measured pin
  covers a scale-down that does not come from the HPA. Post-verification
  must detect the UID change.
- **Not measured:** Argo CD, Cilium, k3d, a real multi-node cloud cluster,
  conntrack flush, `PodDisruptionBudget`, VPA, StatefulSet, DaemonSet and
  Jobs; kubelet probes under the Calico Deny or a `ClusterNetworkPolicy`;
  denying external destinations (`0.0.0.0/0`, `::/0`) with either policy;
  Flux reverting an HPA or Deployment pin; `spec.paused` against a scale;
  `SIGSTOP` on an agent behind an init wrapper, or from the node.
- **Runtime and kubelet versions.** The freeze holding with an exec probe
  depends on runc refusing an exec into a frozen container and on how the
  kubelet counts the resulting "unknown" result (containerd 2.3.4, kubelet
  v1.37.0). Re-verify on runtime or kubelet upgrades.
- **Timing resolution:** polling every 0.3 to 1 s depending on the case,
  plus kubectl latency; Kubernetes events stamped to 1 s; HPA timings depend
  on the phase of the 15 s sync period (spread from about 1 to 15 s); times
  differ between runs for some subcases (for example the scale-down
  `t_revert` median is 0.53 s in run 1 and 0.43 s in run 2). The figures
  above are from run 1.
- **Measured windows.** Recorded in the results file: 60 s (two reconciles
  at 30s) for the Flux hold steps; 90 s for freeze and `SIGSTOP`; 600 s for
  HPA `replicas=0`; 45 s for probes under isolation. From the code, not
  recorded in the results file: 15 s for the network streams (`WINDOW` in
  `cases/netpol.py`); 20 s for the paused Deployment, 25 s for the
  scale-down holds (deletion cost, out of the selector) and 30 s for the
  drain subcases (`WINDOW` in `cases/deployment.py`); 75 s for the HPA hold
  steps (`SCALE_DOWN_WINDOW` in `cases/hpa.py`). A hold is only known to
  last for its window.
- The HPA ran with `scaleDown.stabilizationWindowSeconds` shortened to
  15 s from the 300 s default.

### Evidence

- Summary: [`spikes/containment/RESULTS.md`](../spikes/containment/RESULTS.md).
- Tables and notes:
  [`spikes/containment/results/2026-12-10-local-kind.md`](../spikes/containment/results/2026-12-10-local-kind.md);
  raw records:
  [`spikes/containment/results/2026-12-10-local-kind.json`](../spikes/containment/results/2026-12-10-local-kind.json).
- Environment: kind v0.33.0, 3 nodes, `kindest/node` v1.37.0 by digest,
  containerd 2.3.4; Calico v3.33.1, Flux v2.10.1, metrics-server v0.9.1;
  pins in [`spikes/containment/pins.json`](../spikes/containment/pins.json),
  bring-up in
  [`spikes/containment/results/bringup.txt`](../spikes/containment/results/bringup.txt).
  Run on the maintainer's workstation (Docker Desktop on Windows with
  WSL2). The manual CI workflow `.github/workflows/spike.yml` was not run
  for these numbers.
- The gitops case ran at the same time as the `SIGSTOP` and freeze cases,
  in separate namespaces and nodes and outside Flux's scope (notes in the
  results file). Every interval is monotonic; wall-clock time was not used
  for intervals.

## ADR-014: Shape of the controller

- **Date:** 2026-12-09
- **Status:** accepted (2026-12-09, by delegation of the lead maintainer)
- **Tasks:** TASK-024 (M1-C, controller and just-in-time RBAC), TASK-014
  (ephemeral sensor container), TASK-016 (M1-D, actuators).

### Context

ADR-007 asks for a control plane in `bladerunner-system` whose controller
only reads at rest and receives a per-session `RoleBinding`, with no path to
an actuator except through the policy engine. In M1-B the engine, the
signature verifier, the redaction and the actuators all ran in one Python
process, so code in that process could call an actuator without the engine
(accepted as out of the threat model until this task), and the process that
parses the suspect agent's data was the same one that held the actuator's
capability. A Kubernetes ServiceAccount is per pod, not per container, so
the boundaries that matter are between pods and between containers that do
or do not mount a token.

### Decision

1. **Processes and identities.**

   | Piece | Runs in | Identity | May |
   |---|---|---|---|
   | controller (sessions, sensors, evidence, operator CLI) | `bladerunner-controller` Deployment, container `controller` | SA `bladerunner-controller`; the projected token is mounted only in this container (`automountServiceAccountToken: false` on the pod) | At rest: `get`, `list`, `watch` on pods, deployments, replicasets, statefulsets and rolebindings, through a `Role` per huntable namespace. Per session: what the observe binding grants |
   | engine (policy engine and signature verifier) | same pod, container `engine` | no token | Holds the capability keys and reads the signer configuration; talks to the controller over a Unix socket |
   | redaction worker (ADR-011) | long-lived child process of the controller container, with a deadline and a kill | inherits the container, gets a minimal environment and never opens the token | Redacts JSON from stdin to stdout |
   | granter (session `RoleBinding`s and the reaper) | `bladerunner-granter` Deployment | SA `bladerunner-granter` | Per huntable namespace: `create`, `delete`, `get`, `list`, `watch` on rolebindings, and `create`, `delete`, `get`, `list`, `escalate` and `bind` on roles (the session's observe Role, pinned by the `bladerunner-session-role` policy; TASK-014 E5), and `bind` on the cluster role `bladerunner-session-contain` only. Never `update` or `patch` |
   | actuator | `bladerunner-actuator` Deployment | SA `bladerunner-actuator` | Nothing at rest; per contain session, what the contain binding grants |

2. **Capabilities across processes.** Orders to the actuator and to the
   granter travel over in-cluster HTTP (standard library), restricted by a
   `NetworkPolicy` to the controller pod, and carry an HMAC-SHA256 over the
   canonical JSON of `{order_id, kind, session_id, decision_id?, action,
   target{kind, namespace, name, uid}, exp, nonce}` (`decision_id` only in
   actuator orders: granter orders have no decision) with `exp` at most 60
   seconds ahead. (TASK-034: every order also carries `issued_at`, and the
   actuator and the granter refuse one issued before they started.) There are two keys: one shared only by the engine and the
   actuator, one only by the engine and the granter. The controller
   container mounts neither, so the process that parses hostile data cannot
   order anything. The receiver checks the MAC, the expiry, the single use
   of the nonce and that it executes that kind of order.
3. **Cancellation.** Every actuator order names its `decision_id`. On
   abort the engine cancels the decision's token and sends
   `cancel(decision_id)`; the actuator checks its cancelled set right before
   each mutating call. Every mutation of the target pod carries its UID as
   a precondition: a JSON patch whose first operation is
   `{"op": "test", "path": "/metadata/uid"}`, or `DELETE` with
   `preconditions.uid`. The rung 2 `NetworkPolicy` is created by name and
   selects only the quarantine label; that label is applied to the pod with
   the same UID test, so the isolation is bound to the UID through the
   label. The residual window is one HTTP call already sent.
4. **Session bindings.** The engine orders the granter to create the
   observe binding when a session opens, to delete the session's bindings
   on close or abort, and to delete and recreate them when a signed TTL
   extension moves `bladerunner.io/expires-at`. The controller's watchdog
   aborts sessions at TTL expiry (superseded: there is no watchdog; the
   session's own clock and the engine's sweep end a session at its TTL, see
   the amendment of 2026-12-10 and `docs/architecture.md`). The granter's reaper runs every 15 seconds
   independently of the controller and deletes any binding to a
   `bladerunner-session-*` role whose expiry has passed, whose expiry is
   missing or unreadable, or whose `creationTimestamp` is older than the
   8-hour maximum lifetime. A `ValidatingAdmissionPolicy` rejects session
   bindings without the session label, an expiry at most 8 hours ahead, the
   expected subject and the target-pod annotation.
5. **Sensors are rung 0.** The observe binding is granted to the
   controller's ServiceAccount and allows `patch` on
   `pods/ephemeralcontainers` and `get` on `pods/log`. A
   `ValidatingAdmissionPolicy` limits that patch to the target pod named on
   the session binding, to the sensor image by digest, with no volume
   mounts and a restricted security context, so the permission cannot be
   used as an arbitrary `exec`. The sensor writes to stdout and the
   controller reads it through `pods/log`; the isolating `NetworkPolicy` of
   rung 2 can therefore deny all traffic, which replaces "except
   Bladerunner's channel" in ADR-007.
6. **Signer path.** The path of `ssh-keygen` comes from an immutable
   ConfigMap mounted in the engine container and read once at start
   (`sshsig.configure`); there is no environment variable. The image ships
   `/usr/bin/ssh-keygen` owned by root.
7. **Kubernetes client.** A minimal client on `http.client` from the
   standard library. No new runtime dependency.
8. **Operator interface in M1.** `kubectl exec` into the controller
   container runs the CLI, which talks to the controller process over a
   local socket. A `HuntSession` custom resource and an authenticated API
   are left for M2.

### Alternatives

- **One process and one ServiceAccount**: the process that parses hostile
  data would hold write permissions and the actuator capability.
- **The operator creates the session binding with their own credentials**:
  no standing write permission in the control plane, but nothing removes
  the binding if the operator does not.
- **A `HuntSession` custom resource as owner of the bindings**: garbage
  collection for free, but it adds a CRD and its controller in M1.
- **The `kubernetes` Python client**: seven new runtime dependencies.

### Consequences

- The engine's `_apply` becomes a remote call; the static test that keeps
  actuators behind the engine checks the HMAC client instead.
- The granter holds standing `create` and `delete` on rolebindings in the
  huntable namespaces. It cannot escalate (bind is limited to two named
  roles; superseded by the second correction of the amendment of 2026-12-11:
  it holds `escalate` and `bind` on roles, bounded only by the two admission
  policies) but it can delete other rolebindings there: a denial of service,
  declared in `SECURITY.md`.
- After the controller dies a session binding lives at most until its
  expiry plus 15 seconds, while the granter is running.

### Amendment (2026-12-10): where the sessions live

- **Status:** accepted (2026-12-10, by delegation of the lead maintainer)
- **Task:** TASK-024 (batch c4a3)

**What changed against design D5 and item 1 above.** The sessions (`HuntSession`), their
`PolicyEngine`, the signature verifier, the nonce store, the evidence and the `CancelSender` move
from the `controller` container to the `engine` container. The `controller` container keeps
everything that touches the suspect agent's data before it is an event: the sensor stream
reader (`pods/log`, TASK-014), the normalizer, the redaction worker of each session, the
Kubernetes `TargetResolver` and the operator's socket.

**Why.** A `PolicyEngine` binds to its `HuntSession` in one process: it needs the session's
lock for its settlements, the engine binding's MAC, the shared cancel token and a resolver
called outside that lock. With the sessions in the controller and the keys in the engine,
every engine step would have to cross the socket as a session proxy. The engine container is
the only one that can hold both the state and the keys; what it gives up is the token, so the
resolver becomes a request to the controller.

**How the two containers talk.** Two Unix sockets in memory-backed `emptyDir` volumes, each
served by one container and answered only to the other's uid (`SO_PEERCRED`):

| Socket | Served by | Carries |
|---|---|---|
| `engine.sock` | engine | from the controller: normalized and redacted events per session (`session.record`), operator commands (`session.abort`, `status`) |
| `resolver.sock` | controller | from the engine: target lookups (`resolve_target`: kind, namespace, name to a uid or none) |

The engine mounts the resolver folder read-only and connects only to a server running as the
controller's uid. Every message is a 4-byte length and one JSON object with a protocol version
and a type, at most 1 MiB; every request has a deadline; a malformed, oversized, unknown-type or
wrong-version message gets a fixed code and never stops the server. Every message from the
controller is untrusted input to the engine: it is checked field by field, and an event that
does not have the normalizer's shape is stored empty and marked. A lookup that fails or misses
its deadline is a `target_unresolved` refusal (C10), never a held lock.

**Consequences.**

- The controller container still mounts no key and the engine container still mounts no
  token; the static manifest test checks both, and that the evidence volume is mounted in the
  engine only. The controller's config names no key file.
- An abort in the engine cancels the decision's token at once; the `CancelSender` wired into
  every session's engine posts the signed `cancel(decision_id)` from its own thread, so an
  abort waits for nobody, not even an actuator that does not answer.
- The normalizer and the redaction worker never run in the engine: the engine stores the
  controller's events as they came. A compromised controller can forge or drop observations,
  as it could before; it still cannot order anything, since it holds no key.
- The fingerprint key of a session's observations is the controller's, generated per session
  in the controller; the engine's evidence store keeps its own for the session's own records.
- Each process has its own entry module (`bladerunner-controller`, `bladerunner-engine`,
  `bladerunner-granter`, `bladerunner-actuator`), and the operator's command inside the image
  is the standard-library `bladerunner-ctl`.

### Amendment (2026-12-11): what the controller can order on its own

- **Status:** accepted (2026-12-11, by delegation of the lead maintainer); the residual risk
  confirmed by the lead maintainer (2026-12-11) on the one-pod bound of the second correction
- **Task:** TASK-024 (batch c4b2, fix round 1)

**What changed.** The operator's commands (C18) go from `bladerunner-ctl` to the controller's
operator socket, which relays them to `engine.sock`. The `engine.sock` row of the table in the
amendment of 2026-12-10 now reads:

| Socket | Served by | Carries |
|---|---|---|
| `engine.sock` | engine | from the controller: normalized and redacted events per session (`session.record`); the operator's commands as the controller relays them: `session.open`, `session.sensors_ready`, `session.status`, `session.extension_request`, `session.extend`, `session.close`, `session.abort`, `proposals.list`, `proposals.show`, `proposals.submit_approval`; and `status`, `ping` |

`decide` and `execute` are not commands on any socket.

**The guarantee, restated.** The consequence of the amendment of 2026-12-10 that a compromised
controller "still cannot order anything" is replaced by this one. A compromised controller can
open observe sessions, and each open makes the engine order the granter to create the session's
own Role `br-<session>-observe` (`patch` on `pods/ephemeralcontainers` and `get` on `pods/log`,
each with `resourceNames: [<target pod>]`) and bind it to the controller's own ServiceAccount in
the session's namespace. Both rights are limited to **one pod**, the session's target, by RBAC
itself (TASK-014, E5; second correction of 2026-12-11, below); the ephemeral-container patch is
further pinned to the sensor's shape by the `bladerunner-sensor-attach` admission policy. It cannot obtain contain rights, extend a
session, approve, decide or execute: each of those needs a human signature that the engine
verifies against the policy's `allowed_signers`, and the controller holds no key. `session.open`
itself is not signed: in M2 a tripwire opens observe sessions without a person, and the bound
below is what holds instead.

**The residual risk and its bounds.** With the controller compromised, an attacker holds observe
rights on huntable pods without a person. They are bounded as follows, and each bound has a test:

- **Observe only.** No unsigned command leads to a `grant_contain` or a `regrant`
  (`tests/test_engine_operator.py::test_what_the_controller_relays_unsigned_only_ever_grants_observe`).
- **One huntable namespace per session.** The engine refuses any kind other than `Pod`
  (`not_a_pod`), a namespace outside the policy's `huntable` list (`not_huntable`) and a TTL
  above `MAX_TTL`, 4 hours (`bad_request`). The session names one Pod, and the binding's
  `get pods/log` and sensor attach cover **that pod only**: the binding refers to the session's
  Role `br-<session>-observe`, whose two rules name the target pod (before TASK-014 E5 they
  covered every pod of the namespace; see the corrections below)
  (`tests/integration/test_session_rolebinding_kind.py::test_the_binding_is_present_while_open_and_absent_after_an_abort`
  asserts `kubectl auth can-i get pods/<pod> --subresource=log` yes on the target and no on another pod of the namespace;
  `tests/test_engine_operator.py::test_an_open_on_anything_but_a_pod_is_refused`,
  `::test_a_malformed_open_is_refused`).
- **At most 8 open sessions.** `MAX_SESSIONS` in `bladerunner.engine.sessions` is 8; an open past
  it is refused with `too_many_sessions`
  (`tests/test_engine_operator.py::test_open_sessions_are_capped_at_a_small_constant`).
- **The sensor image, in its pinned shape, nothing else.** The `bladerunner-sensor-attach`
  admission policy limits the patch on `pods/ephemeralcontainers` to the session's target pod and
  to one shape: the sensor image by digest running its own entrypoint (no `command`, `args` or
  `workingDir`), no environment, no volume, no terminal, the fixed sensor uid and gid 61000, and
  a restricted security context (seccomp `RuntimeDefault`, every capability dropped, no
  privilege escalation, read-only root, default `procMount`). `targetContainerName` is allowed
  (TASK-014 shares the agent container's process namespace); the sensor's own uid keeps the
  agent's `/proc/<pid>/root` and `environ` closed. The sensor image has no shell; it carries
  the distroless Python interpreter, which runs only its fixed entrypoint (the sensor file, with
  `-I`), and the policy forbids `command` and `args`, so that entrypoint is the only program it
  can run (the interpreter was accepted by the lead maintainer on 2026-12-11, TASK-014)
  (`tests/test_k8s_manifests.py::test_the_sensor_attach_policy_pins_each_field`,
  `tests/integration/test_session_rolebinding_kind.py::test_the_observe_binding_admits_only_the_pinned_sensor`).
  The admitted names are `br-sensor-<session>` at the session's open and
  `br-sensor-<session>-<n>` for the sensor of its n-th signed extension (n up to
  `MAX_EXTENSIONS`, 4), one sensor per patch: the sensor runs a fixed lifetime, so each
  extension attaches a fresh one (TASK-014 E7; superseded by the amendment of 2026-12-13: the
  next sensor is attached only when the current one terminates, one sensor per pod).
- **Time.** Every binding carries the session's expiry; the granter's reaper deletes it at most
  15 seconds after it, and the admission policy refuses an expiry more than 8 hours ahead.
  Reopening renews the rights, within the cap above.
- **On the record.** Every open writes its `prepare` transition in the session's evidence with
  the actor the operator gave and the channel, `operator_socket`
  (`tests/test_engine_operator.py::test_every_open_is_recorded_with_its_actor_and_channel`). The
  actor is declared, not authenticated: the authenticated identity of a person is the Kubernetes
  audit record of their `pods/exec` into the controller container.

What the attacker gains is reading the logs of **the target pod** it named in the open (any pod
of a huntable namespace it chooses, one per session), for at most 4 hours per open and renewable
by reopening, and attaching the pinned sensor to that pod. A pod's logs can hold tokens,
connection strings or personal data. (Before TASK-014 E5 the bound was every pod of the
namespace; see the corrections below.) Its availability powers are these: it can abort or close any session, fill the
8-session cap so that no person can open one, and, because the admission policy denies any
sensor attach in a namespace with two observe bindings, deny the sensor of a session by opening a
second one in its namespace. Evidence growth is bounded by the engine's evidence quota (below).
The emergency-shutdown runbook (`docs/runbooks/emergency-shutdown.md`) removes every session
binding without the controller.

**Correction (2026-12-11, final review of block c).** This amendment first said that the
attacker gains "reading the target pod's logs" and that observe rights apply to "one Pod". That
was wrong: `bladerunner-session-observe` is a ClusterRole bound by a RoleBinding with no
`resourceNames`, so `get pods/log` holds for every pod of the namespace for as long as the binding
exists. The residual risk was accepted on the wrong bound, so **the lead maintainer must
re-confirm it** on the bound stated here (or ask for a signed `session.open`). Until then the
acceptance of this risk was pending. (The per-session Role this correction carried to TASK-014 is
now in place, and the risk was confirmed on it: see the second correction below.) The correction
also states:

- **Evidence.** A compromised controller cannot get the controller pod evicted by filling the
  evidence volume: the engine keeps one evidence quota over every session, open and closed
  (`EVIDENCE_QUOTA_BYTES`, 768 MiB of the 1 GiB `emptyDir`, the other 256 MiB kept for what is
  always written: transitions, seals, the nonce store and, since TASK-014, up to
  `MAX_SENSOR_STATUSES` (32) distinct sensor statuses per sensor of the session, one sensor per
  generation (at most 5, so 160 events); concurrent status
  requests can pass that count by the requests in flight, at most 8 more, a bounded overshoot),
  refuses with `evidence_quota` once a
  write would not fit, bounds each event from the controller to 256 KiB (`event_too_large`) and
  caps the checkpoints the unsigned relayed commands write at 128 per session
  (`checkpoint_limit`) (`tests/test_engine_evidence_quota.py`). Once the quota is spent, new
  sessions and events are refused until the evidence is copied out and the pod restarted.
- **Replay after a receiver restart.** The granter's and the actuator's nonces live in memory: an
  order captured on the wire can be replayed within its 60 s if that receiver restarts in that
  window. Capturing it needs a network position in the cluster; declared, not fixed in M1.

**Second correction (2026-12-11, TASK-014 block e, E5): the observe scope is one pod again.**
The ClusterRole `bladerunner-session-observe` is gone. For each session the granter creates a
Role `br-<session>-observe` in the target's namespace whose only rules are `patch` on
`pods/ephemeralcontainers` and `get` on `pods/log`, both with `resourceNames: [<target pod>]`,
labelled with the session, and binds it to the controller with the observe RoleBinding. So a
compromised controller that opens sessions reads the log of, and attaches the pinned sensor to,
**the target pod of each session only**, for the session's lifetime (`kubectl auth can-i get
pods/log` on another pod of the namespace answers no, `tests/integration/test_session_rolebinding_kind.py`).
How it is held:

- The granter gets `escalate` and `bind` on roles in the huntable namespaces, the API's minimum
  to create and bind a Role with rights it does not hold (holding them instead would let the
  granter read every pod's log). Neither verb takes a resource name on create, so admission pins
  both: the new `bladerunner-session-role` policy (`failurePolicy: Fail`) admits a Role named
  `br-hs-<16 hex>-observe`, or labelled with a session, or created by the granter, only from the
  granter and only with exactly those two rules, one resourceName equal to its
  `bladerunner.io/target-pod` annotation, its session and mode labels and an `expires-at` at most
  8 hours after its creation; the `bladerunner-session-rolebinding` policy admits an observe
  binding only to the Role `br-<its session>-observe` and a contain binding only to
  `bladerunner-session-contain`.
- Revoke, regrant and the reaper handle the session Role like the binding (the same uid
  preconditions, `expires-at` and 8-hour lifetime), and the emergency-shutdown runbook deletes
  every Role named exactly `br-hs-<16 hex>-observe` (`^br-hs-[0-9a-f]{16}-observe$`, fix wave W9)
  in every namespace.
- Declared: the granter can now also delete other roles of the huntable namespaces, a denial of
  service like its rolebinding delete, not an escalation.
- **What holds if a policy is missing: nothing.** The two policies are the only bound on
  `escalate` and `bind`. `failurePolicy: Fail` denies on an evaluation error; it does not apply
  when the `bladerunner-session-role` or `bladerunner-session-rolebinding` policy, or its
  `ValidatingAdmissionPolicyBinding`, is absent (deleted, not yet applied, or admission turned
  off). In that state the granter can create any Role in the huntable namespaces and bind it to
  any subject, itself included: namespace admin there, with Secrets and `pods/exec`. Before E5 a
  missing rolebinding policy still left the granter able to bind only the two session ClusterRoles.
  Removing a policy needs rights on `admissionregistration.k8s.io`, which no bladerunner account
  holds; the deployment applies both policies with their bindings and must check they are
  present. On kind, the granter impersonated is refused a Role of an unrelated name, with no
  label and `*`/`*` rules, by `bladerunner-session-role`, and a binding of such a Role to itself
  by `bladerunner-session-rolebinding`
  (`tests/integration/test_session_role_kind.py::test_the_granter_cannot_make_or_bind_an_arbitrary_role`).

The rest of the residual risk above stands (unsigned `session.open`, the availability powers).
**The lead maintainer confirmed the accepted risk (2026-12-11)** on the one-pod bound, with
`session.open` unsigned.

### Amendment (2026-12-13): one sensor per pod, and a target that cannot be the sensor

- **Status:** accepted (2026-12-13, by delegation of the lead maintainer, final review of block e)
- **Task:** TASK-014 (block e fix wave, W1 and W2)

**One sensor per pod (W1).** An ephemeral container has no resources of its own: the pod sensor
runs in the target pod's cgroup and draws on its memory limit. Observe draws memory from the
target pod's budget; one sensor per pod; a pod with no memory headroom may be OOM-killed by the
sensor — declared risk. Measured on kind on 2026-12-13, on the benign agent (memory limit
64 MiB, QoS Guaranteed), at steady state about five minutes after the attach: the sensor
process (`python3.13 -I -B /opt/bladerunner/podsensor.py`) had `VmRSS` 23528 kB (`RssAnon`
12620 kB, `RssFile` 10908 kB) and `VmHWM` 23528 kB, read from `/proc/<pid>/status` inside the
kind node (`docker exec bladerunner-control-plane`); `crictl stats` gave 13.26 MB for the sensor
container against 16.78 MB for the agent container. `kubectl top` was not available (no
metrics API). Before this amendment each signed extension attached a fresh sensor while the old
one ran, and a closed session's sensor ran on for its 4-hour lifetime, so repeated opens and
extensions accumulated sensors in the pod until the agent was OOM-killed (seen on kind: the
benign agent restarted twice).

- The `bladerunner-sensor-attach` policy refuses a new `br-sensor-*` when the pod's old object
  shows a `br-sensor-*` that has not terminated (running, waiting, or with no status yet). The
  controller makes the same check before its patch and refuses the open with `sensor_running`;
  the session is rolled back.
- A signed extension only moves the deadline the sensor is read to. The next generation,
  `br-sensor-<session>-<n>`, is attached when the current sensor terminates (its fixed lifetime
  ends, or it is killed) while the session is still live; the gap is declared DEGRADED
  `handover_gap_<n>`, and an attach that fails is UNAVAILABLE `extension_sensor_not_attached`.
- A closed session's sensor runs on until its lifetime ends, and a new session on that pod is
  refused until then (`sensor_running`): an availability cost accepted for the memory bound.
- The compromised-controller loop is bounded: a compromised controller can no longer stack
  sensors in a pod by opening, closing and extending sessions. The policy admits one sensor per
  pod at a time, whoever asks.

**A target that cannot be the sensor (W2).** The sensor's only isolation from the agent whose
process namespace it shares is its own uid 61000 with no capability. The controller attaches
only when:

- the target's namespace enforces the restricted Pod Security Standard
  (`pod-security.kubernetes.io/enforce=restricted`), read with a `get` on that Namespace (the
  controller's Role names it, `resourceNames`); and
- every container and init container of the pod has an effective `runAsUser` and `runAsGroup`
  (its own, or the pod's) that are set and not 61000, a `runAsUser` that is not 0,
  `runAsNonRoot: true`, is not privileged, and adds no capability.

Anything else is refused with `target_uid_unsafe` (a declared 61000 keeps its own code,
`target_runs_as_sensor_uid`). The admission policy refuses a sensor in a namespace that does not
enforce restricted. The policy also pins the sensor's termination message (`File`, the default
path) and its `imagePullPolicy` (`Never`, as deployed), so the kubelet never copies a failed
sensor's log into the pod's status (W4). **Residual:** the controller checks what the pod
declares, not what runs. A process that changes to uid 61000 after it starts needs `setuid`,
which restricted forbids (`allowPrivilegeEscalation: false`, every capability dropped), so it
is not expected, but the controller does not prove it.

Tests: `tests/test_ephemeral_spec.py` (each refusal),
`tests/test_k8s_manifests.py::test_the_sensor_attach_policy_admits_no_sensor_while_another_has_not_terminated`,
`::test_the_sensor_attach_policy_needs_a_restricted_namespace` and
`::test_the_sensor_attach_policy_pins_the_termination_message_and_the_pull_policy`, and on kind
`tests/integration/test_ephemeral_kind.py::test_a_pod_holds_one_sensor_so_a_second_open_is_refused`
(open, close, open again: refused with `sensor_running`, `restartCount` unchanged),
`::test_the_policy_admits_no_second_sensor_while_one_runs`,
`::test_the_benign_agent_in_a_restricted_namespace_is_attached`,
`::test_a_pod_whose_uid_is_undeclared_is_refused` and
`::test_the_policy_refuses_a_sensor_with_another_termination_message_or_pull_policy`.

**Round 2 (re-review of 2026-12-13).** The identity check also covers a non-sensor ephemeral
container (`kubectl debug`) and refuses a pod whose `supplementalGroups` or `fsGroup` hold
61000. A refusal for an earlier sensor names its state (`sensor_running`, `sensor_waiting`,
`sensor_starting`). A sensor that never starts (its image never pulled) ends only with the pod: it
is declared UNAVAILABLE `sensor_stuck_waiting`, and the pod needs a restart by an administrator
before it can be hunted again. A restricted agent can still get the sensor OOM-killed by filling
the pod's memory: declared in the evidence (`sensor_terminated`), with a replacement only in an
extended session and at most 4 times. Declared risks, accepted with the memory bound.

## ADR-015: Signed promotion to enforce, and a contain grant scoped to the target

- **Date:** 2026-12-14
- **Status:** accepted (2026-12-14, by the lead maintainer)
- **Tasks:** TASK-016 (rung 1–2 actuators), TASK-026 (deterministic detectors),
  TASK-027 (minimal arena). Amends ADR-013 item 2 and ADR-014's grant table.

### Context

- `session.open` accepts `mode: "enforce"` and only checks that the caller names
  the loaded policy version (`engine/operator.py`, `Operations.open`). Any caller
  can read that version from `session.status`. The amendment of ADR-014 of
  2026-12-11 accepted an unsigned open for `observe` only. Until now nothing
  proposed, so an `enforce` session could not act. TASK-026 adds the first
  deployed proposer: from then on, a compromised controller could open
  `enforce`, feed forged events and get rung 1–2 containment, which runs
  without a signature, with no person involved.
- The contain binding refers to the cluster role
  `bladerunner-session-contain`, which grants `patch` on every pod,
  Deployment and HPA of the session namespace and `create`/`delete` on every
  network policy there, for as long as the binding lives. The limit to the
  target lives only in the actuator's code.
- The technical specification already says that a tripwire opens sessions in
  `observe` only and that `enforce` needs the operator.

### Decision

1. **Every session opens in `observe`.** `session.open` with
   `mode: "enforce"` is refused with the fixed code `open_is_observe_only`,
   whatever else it carries. The wire keeps the `mode` key, so an older
   controller fails closed. `bladerunner-ctl hunt start` loses `--mode` and
   `--policy`. The in-process `HuntSession` constructor still accepts
   `Mode.ENFORCE` for tests and the in-process demo; the trust boundary is the
   engine socket, and no deployed path builds an `enforce` session.
2. **Signed promotion.** A new lifecycle event `promote` is a self-loop on
   `observing` and on `proposal`. It is a gated event: `apply(promote)` is
   refused, and only the approval verifier can drive it. Because it is a
   transition, every approval signed before the promotion is stale
   (`transitions_since`): nothing signed in `observe` is reused in
   `enforce`. The session keeps its opening mode in `SessionInfo.mode` and gains
   an effective mode, which every enforce check reads. The promotion writes a
   session event `mode_promoted` (actor, principals, payload hash, signed
   head). There is no demotion: an `enforce` session ends by close, abort or
   TTL. An open proposal is evaluated again after the promotion, against a new
   checkpoint.
3. **What is signed.** The approval payload keeps version 2. A promotion is
   `action: "promote_enforce"`, `rung: 0`, `proposal_id: null`, no
   justification or corroborations, and carries the session id, the target
   (cluster, namespace, kind, name, UID), the evidence checkpoint (sequence
   and hash) and its nonce, `issued_at`, `expires_at` and
   `session_expires_at` equal to the session's current expiry (the remaining
   TTL as an absolute time). Validity is bounded by the policy's
   `approval_validity` (600 s in the default policy) and by the verifier's
   15-minute ceiling. The policy is bound through the checkpoint: the first
   event of the chain records `policy_version` and `policy_sha256`, and the
   signed checkpoint covers that prefix. The verifier refuses a promotion
   that is unsigned, signed by a key whose role lacks the right, for another
   session, expired (wall or monotonic clock), replayed (nonce), on a
   recreated pod, on a superseded checkpoint, after an extension changed the
   expiry, an `extend_ttl` approval used to promote or the reverse
   (`wrong_action`), or on a session already promoted (`already_promoted`,
   new code). `promote_enforce` is a new signer right in `signer_roles`; the
   default policy gives it to `operator` and `security`, one person.
4. **Contain only after a promotion.** The engine asks the granter for the
   contain grant only for a promoted session, once, when the promotion is
   accepted, and records the granter's answer in the evidence; the granter
   refuses an order for a session the order does not mark as promoted. An
   `observe` session never holds contain rights, and every rung stays a
   proposal there.
5. **A contain Role per session.** The cluster role
   `bladerunner-session-contain` is removed, and the granter loses `bind` on
   it. The granter creates a Role `br-<session>-contain` and binds it to the
   actuator. Each rule has one API group, one resource, fixed verbs, no
   wildcard and, except for `create`, `resourceNames` with one name:

   | API group | Resource | Verbs | `resourceNames` |
   |---|---|---|---|
   | `""` | `pods` | `get`, `patch` | the target pod |
   | `apps` | `replicasets` | `get` | the owning ReplicaSet |
   | `apps` | `deployments` | `get`, `patch` | the owning Deployment |
   | `autoscaling` | `horizontalpodautoscalers` | `get`, `patch` | the HPA that scales it |
   | `crd.projectcalico.org` | `networkpolicies` | `get`, `delete` | `br-<session>-isolate` |
   | `crd.projectcalico.org` | `networkpolicies` | `create` | none (RBAC cannot name a `create`) |

   The owner rows exist only when the owner exists. The granter resolves
   the owners with its own reads, never from the order: it reads the pod and
   refuses if its UID is not the order's, follows the controller
   `ownerReference` to the ReplicaSet and its Deployment, and finds the HPA
   whose `scaleTargetRef` is that Deployment; more than one HPA is refused
   (`ambiguous_hpa`). Other owners (StatefulSet, DaemonSet, Job) get no owner
   rule and their pins are `not_achievable`. Names and UIDs go into
   annotations of the Role and into the granter's answer, which the engine
   records; the actuator's orders carry them and the actuator checks them
   against its own reads. The granter gains `get` on pods, ReplicaSets and
   Deployments and `list` on HPAs in the huntable namespaces.
   The rules for `pods/ephemeralcontainers` (the suspend container) and
   `pods/log` (its result) are part of this shape, but they are added only
   together with the admission policy that pins that container (TASK-016);
   until then the Role does not carry them.
6. **Admission policies fix the shape.**
   - `bladerunner-session-role` admits a second form, `br-<session>-contain`,
     with exactly the rules above (a subset when an owner is absent), names
     equal to the annotations, and the same expiry rules as the observe Role.
   - `bladerunner-session-rolebinding` binds a contain grant only to the Role
     `br-<session>-contain`, with the actuator as the only subject.
   - A new `bladerunner-isolation-policy` pins every `create` and `delete` of a
     Calico network policy by the actuator: name `br-<session>-isolate`;
     selector exactly the session's quarantine label; types Ingress and
     Egress; one `Deny` rule each way with no source or destination, so it
     also denies `0.0.0.0/0` and `::/0`; fixed `order`; no `Allow` or `Pass`.
     The actuator has no `update` or `patch` on network policies.
   - A new `bladerunner-actuator-writes` limits the actuator's updates by
     field: on the pod, only the quarantine label, BladeRunner annotations
     and `controller.kubernetes.io/pod-deletion-cost`; on the Deployment, only
     `spec.paused` and BladeRunner annotations; on the HPA, only the
     scale-down behaviour, `minReplicas`/`maxReplicas` and BladeRunner
     annotations. If TASK-016 measures that Flux's
     `kustomize.toolkit.fluxcd.io/reconcile: disabled` annotation holds the
     containment, that one annotation is also admitted on the Deployment and
     the HPA, and on objects that carry Flux's labels only. RBAC names the
     object; this policy names the field, so the contain grant cannot change
     an image or a template. It does not see `pods/ephemeralcontainers`: the
     suspend container is pinned by its own admission policy (TASK-016).
   All of them fail closed (`failurePolicy: Fail`), and `up.sh` checks each
   binding.
7. **The isolation is containment, not a right.** Revoke, the reaper and the
   emergency shutdown runbook delete the contain Role and binding, never the
   containment itself. The runbook lists what stays in place, with the manual
   command that removes each: the policy `br-<session>-isolate`, the
   quarantine label, the paused Deployment, the HPA pin, the
   `pod-deletion-cost` annotation, any Flux annotation and processes left
   stopped. Abort does not revert containment (ADR-010).

   > **Amendment, 2026-12-14 (lead maintainer), to items 6 and 7.** After the
   > security review of the implementation, the actuator cannot write
   > `controller.kubernetes.io/pod-deletion-cost` and cannot change an HPA's
   > `minReplicas` or `maxReplicas`: raising the bounds would scale the suspect
   > out into pods without the quarantine label, and a low deletion cost would
   > let the ReplicaSet remove the quarantined pod on a scale-down. The HPA pin
   > is set only through `behavior`: `selectPolicy: Disabled` in both
   > directions, every other behaviour field as it was. `regrant` never widens
   > or moves the contain scope: it re-reads the owners and answers
   > `scope_changed` for any difference, and an ok answer to a contain order
   > always carries its scope. This hardens the decision; the status stays
   > accepted. The pod-deletion-cost annotation leaves the list of what stays
   > in place in item 7.

   > **Open risk, 2026-12-14, to be decided by an ADR before rung 2 is
   > deployed (TASK-016).** A contained pod that is evicted (for example a
   > suspect that writes past its own `emptyDir` `sizeLimit`) is replaced by
   > its ReplicaSet without the quarantine label: the replacement is outside
   > `br-<session>-isolate`, and a paused Deployment or a pinned HPA does not
   > stop the ReplicaSet from replacing a failed pod. The contain grant does
   > not follow it: the Role names the evicted pod only, and a regrant answers
   > `scope_changed`. Options include isolating by the owner's pod selector,
   > which changes item 6's isolation policy, or pinning the ReplicaSet so it
   > creates no pods. Until that ADR, this item does not hold for a suspect
   > that can get its own pod evicted. The actuator's check of the owners
   > against its own reads (item 5) also comes with TASK-016.
   >
   > **Decided, 2026-12-15:** ADR-016 items 1 to 4.
8. **Amendment of ADR-013 item 2 for M1:** the contain grant names only
   `crd.projectcalico.org/v1` network policies. `networking.k8s.io` and
   `projectcalico.org` are dropped. An aggregated API such as
   `projectcalico.org/v3` with the Calico API server is not seen by the
   cluster's admission policies, so the isolation policy could not pin it;
   the product path through it needs another bound and is out of M1.
9. **What does not change.** `observe` still opens without a signature (risk
   accepted on 2026-12-11). Rungs 3 and 4 keep their signatures (ADR-010,
   ADR-012).

### Alternatives

- **A signed `enforce` open instead of a promotion:** two ways into `enforce`
  and two code paths; the promotion keeps `observe` as the only entry.
- **Admission policies on the actuator's writes only, with the cluster
  role:** CEL cannot check a patch's target UID without a read, and the
  binding stays namespace-wide. Kept as a second layer (item 6), not as the
  bound.
- **Payload version 3 that also signs the policy and the owner names:** the
  owners would come from the engine's resolver, that is from the controller,
  before the signature; the granter reads them anyway, and the recorded
  answer shows them. Rejected for M1; it can come back if a reviewer asks the
  signer to see the owners in the signed bytes.
- **The engine names the owners in the order:** a compromised controller
  could name another Deployment through the resolver.
- **The granter creates the isolation policy at grant time:** it would tie a
  containment object to the grant's lifecycle, and revoke would revert the
  containment.
- **`ClusterNetworkPolicy` (admin network policy):** cluster-scoped, which
  ADR-014 does not grant in M1 (ADR-013 item 6).

### Consequences

- TASK-027's end-to-end run opens in `observe`, detects, proposes, promotes
  with a test key that exists only on kind, then applies rungs 1–2. The kind
  test signer moves ahead of the actuators, because the promotion needs it.
- A tripwire in M2 opens `observe` without a signature; to contain, a person
  signs. This matches "the model only proposes".
- The lifecycle table, the Mermaid diagram, the hypothesis state machines,
  the approval reasons, the policy schema and the runbook change in the
  block that implements this ADR.
- Residual risks, declared in `SECURITY.md`: without the isolation policy or
  its binding, the actuator can create any Calico policy in the namespace
  while a contain binding lives; the policy cannot check that the named
  Deployment or HPA are the real owners and trusts the granter's reads; an
  HPA created after the grant is not covered; the granter's `get pods` lets
  it read the literal `env` of the pods it may hunt.

### Tests

Written red first:

- An `enforce` open is refused with `open_is_observe_only`, with or without a
  policy, through the socket and through the deployed controller.
- A promotion with no signature, a signature for another session, an
  expired one, a replayed one, one from a role without `promote_enforce`, an
  `extend_ttl` approval, one after an extension, one on a recreated pod and a
  second promotion are each refused with their code.
- An approval signed before the promotion is stale after it.
- No contain grant is ever requested or granted for an `observe` session.
- The contain Role names only the target pod, its Deployment and its HPA:
  `kubectl auth can-i` as the actuator denies `patch` on another pod and
  another Deployment of the namespace, and a real patch is refused (kind).
- The role policy refuses a contain Role without `resourceNames`, with a
  wildcard or with an extra rule; the binding policy refuses a contain
  binding to a cluster role (kind).
- The isolation policy admits only the session's deny policy and refuses an
  `Allow`, another selector or another name (kind).
- The writes policy refuses a patch of the target pod's image or of the
  Deployment's template by the actuator (kind).
- Revoke, the reaper and the runbook delete the contain Role and leave the
  containment in place, and the runbook lists it.

## ADR-016: How rungs 1 and 2 isolate, suspend, verify and release

- **Date:** 2026-12-15
- **Status:** accepted (2026-12-15, by delegation of the lead maintainer);
  item 8 closed on 2026-12-16, after its measurement; items 1, 3, 5, 6
  and 7 amended on 2026-12-18, items 6, 9 and 11 on 2026-12-19, items 5, 6
  and 11 again on 2026-12-19, and items 7 and 9 again on 2026-12-20 (see
  the amendments at the end)
- **Tasks:** TASK-016 (actuators of rungs 1 and 2), TASK-027 (minimal arena).
  Amends ADR-010 items 3 and 5, ADR-013 items 1, 2, 4, 5 and 6, ADR-014's
  grant table and item 3 (the UID bound through the label) and ADR-015 items 5
  and 6. Closes the open risk noted in ADR-015.

### Context

- A contained pod can get itself replaced. One that writes past its `emptyDir`
  `sizeLimit`, or logs past an `ephemeral-storage` limit, is evicted, and its
  ReplicaSet creates a pod without the quarantine label. With the selector of
  ADR-015 that pod had full network in 10 of 10 runs, from its first packet.
- ADR-013 says to isolate before suspending. ADR-010 says rungs go up one at a
  time, and suspend is rung 1 while isolate is rung 2.
- ADR-010 leaves containment in place at the end of a session, and ADR-013
  talks of undoing the pins "at session close". Nothing in the engine reverts.
- `SIGSTOP` needs the target's UID: the sensor has another one, and the
  restricted Pod Security Standard forbids `CAP_KILL`.
- ADR-013 left kubelet probes under the Calico Deny unmeasured. Measured since:
  with httpGet, tcpSocket and exec probes, 30 pods each, there was no Unhealthy
  event and no restart in 60 s. "Isolate first" holds for the M1 mechanism.

### Decision

1. **The isolation follows the replacement when it can do so without touching
   another workload.** The policy `br-<session>-isolate` has one of two
   selectors:
   - narrow: `bladerunner.io/quarantine == '<session>'`;
   - wide: `bladerunner.io/quarantine == '<session>' || pod-template-hash ==
     '<hash>'`.

   The wide one needs all of this: a Deployment owns the target through its
   ReplicaSet; `spec.replicas` is 1; no rollout is in progress and no other
   ReplicaSet of the Deployment has replicas; the ReplicaSet carries the
   `pod-template-hash` label; and no other pod of the namespace has that label
   value. Pods that already ended (`Failed`, `Succeeded`) and belong to the same
   ReplicaSet, by UID, do not count: otherwise a suspect that evicts itself once
   before the hunt would force the narrow form.
2. **The granter decides, not the actuator.** It reads the label of the
   ReplicaSet, never the suffix of its name, and writes the value into an
   annotation of the contain Role. Its answer carries the form and, for the
   narrow one, the reason; the engine records it. For this the granter gains
   `list` on pods and ReplicaSets in the huntable namespaces. Time passes
   between the promotion and the action, so the engine asks the granter again
   right before it. That answer may turn wide into narrow, never the reverse;
   without an answer the form is narrow. The order carries the form decided, and
   from the creation of the policy on it is fixed: a regrant keeps it, and the
   verification compares the policy with that form, not with the Role.
3. **Admission checks the hash against the Role.** `bladerunner-isolation-policy`
   takes the session's contain Role as its parameter and admits exactly the two
   forms, the wide one only with the Role's hash. With no contain Role, or with
   two in the namespace, it refuses. So the engine refuses a promotion while
   another contain grant lives in the namespace, and never runs a regrant at the
   same time as a contain or release action. `bladerunner-session-role` also
   matches a Role that carries only the contain mode label, and checks the shape
   of the hash: without that, anyone who can create Roles there could block the
   isolation.
4. **What is not covered is declared.** A narrow isolation writes
   `replacement_not_covered`, with its reason, before the action, and the
   operator notice repeats it.
5. **Order inside rung 1.** The action `suspend` pins the controllers, isolates,
   verifies the isolation and then suspends, if that is achievable. A pin that
   fails is recorded and does not stop the isolation. The wide policy acts when
   it is created, before the label is set, so the pod's UID is checked before
   that. If the label then fails, the result is partial with the isolation in
   force when the form is wide, and not isolated when it is narrow. The evidence keeps two results, `isolation` and `suspension`. Both
   verified: rung 1. Isolation verified and suspension `not_achievable` or
   `unverified`: rung 2, with the reason. Rungs 1 and 2 must need the same authority,
   because `suspend` also isolates: the loader refuses a policy that signs one
   and not the other, or that moves `isolate_network` to another rung. The signed step from
   2 to 3 does not change.
6. **The suspend container.** An ephemeral container `br-stop-<session>-<n>`,
   with an image of ours by digest, the target container's UID and GID (never 0
   or 61000), no capability, command, environment or mount, and the argument
   `stop`; `br-cont-<session>-<n>` with `cont` undoes it. `<n>` is a bounded
   attempt number, one live at a time. A new admission policy,
   `bladerunner-stopper-attach`, pins that shape. The contain Role gains `patch`
   on `pods/ephemeralcontainers`, only together with that policy. It does not get
   `pods/log`: the result is the container's exit code in the pod status, so the
   actuator reads no text of the suspect. A pod with a container of another UID
   is `not_achievable`. The container draws on the pod's memory, so a suspect at
   its limit can have it killed; the suspension is then `unverified`.
7. **Held means checked by two parties.** The actuator answers for its own work,
   and the granter, which takes no data from the suspect, reads again on an order
   of the engine: the target exists with its UID, is `Running` and has its label;
   the policy exists with its exact spec; and which other live pods the same
   ReplicaSet owns. An evicted pod keeps its UID in phase `Failed`, so the UID
   alone proves nothing. A target that is gone or not running is
   `pod_replaced_isolated`, `pod_replaced_not_isolated` or `target_lost`, never
   held. For a suspension, the sensor reports how many processes of the pod are
   **not** stopped, threads included; held needs zero in a scan that began after
   the suspend container ended. The count leaves out only the sensor itself, the
   pause process and zombies with no live thread, the first two named by PID and
   start time, never by a name the suspect can copy. A count of stopped processes would not do: the
   suspect can stop decoys. If a source is missing or a scan is partial, the
   answer is `unverified`.

   The verification repeats while the session lives, and a change writes
   `containment_lost` and notifies a person. After the session closes nothing
   watches. The name of the result is `isolation_policy_in_place`, not "no
   traffic": it always says `established_connections_may_persist`, and lists any
   Calico policy of the namespace that is evaluated before ours.
8. **GitOps: the annotation holds the pins of a Flux Kustomization.** Measured
   with Flux v2.10.1 at a 30 s interval: with
   `kustomize.toolkit.fluxcd.io/reconcile: disabled` every pin stayed, 40 of 40,
   through three intervals and a forced reconcile. Without it, Flux reverted the
   HPA pin whenever Git declares `behavior` (10 of 10).
   - It is written in the same patch as the pin, on the Deployment and the HPA
     only, and only when the object carries both
     `kustomize.toolkit.fluxcd.io/name` and `/namespace`. Those labels are a hint:
     without them the record says there is no sign of Flux, never that the object
     is not managed. An annotation that was already there is kept and not removed.
   - It freezes the whole object: Flux applies no new image and no deletion to it,
     and its Kustomization still reports Ready. The action declares this
     (`gitops_object_held`) before it acts. An object dropped from Git while held
     stays after the release with nothing managing it; a person decides.
   - The release removes the annotation first and then undoes the pins. It does
     not wait for Flux, whose interval can be longer than an action may last, so
     our client can stay the owner of a restored field, and a later removal of
     that field in Git then has no effect. The release declares it.
   - For a HelmRelease, Argo CD or another controller nothing was measured:
     ADR-013 item 6 stands, `not_achievable`, a declared human step.
9. **Release is a signed action on the containment, not on the pod.**
   `release_containment` is a signer right of its own, for `operator` and
   `security`, one person, rung 0, while the session lives. It names the session
   and what was applied, so it also works after the pod was replaced; the steps
   that need the pod are then `not_applicable`. It runs `SIGCONT`, policy, label,
   pins: the agent resumes while still isolated, and one step opens the network.
   A step is done when its effect is seen, not because a container exists. With no
   sensor to see it, `SIGCONT` counts by the exit code 0 of its container and is
   recorded as `resume_unverified`, so a dead sensor does not block the release.
   The action is a self-loop of the state the session is in, like the promotion,
   and never passes through `verifying`. A
   release that stops half way is `release_partial`, with the steps done, and
   each new attempt needs a new signature. A complete release sets the verified
   rung back to 0 and leaves `containment_active`. Orders gain the time they were
   issued, and the actuator refuses one issued before its process started, so a
   captured release cannot be replayed after a restart. The granter writes the
   HPA's prior behaviour into the contain Role, and the admission policy of the
   HPA, with that Role as parameter, admits its return to those values only. If
   the HPA changed between the grant and the pin, it is not pinned and the
   evidence says so. A Deployment that was already paused stays paused. A pod
   with a deletion under way keeps its isolation until it is gone from the API,
   and in the wide form so do the pods of its ReplicaSet while it counts one
   being deleted or does not say (amendment, 2026-12-23: in kind a process whose
   main thread ended outlived its pod's deletion and, with the pod in
   `Terminating` and the policy gone, had the network again). Close, abort and TTL leave the containment in place; after them an
   administrator undoes it with the runbook. This replaces "at session close" in
   ADR-013 item 5.
10. **Evidence before the action.** The sensor sends a bounded inventory of
    processes and connections at intervals, and the engine writes
    `pre_action_evidence` before `authorize`, with the last inventory and its
    age. It reaches the engine through the controller, so a compromised one can
    forge it, and the event says where it came from. With none, or one older than two intervals, the event says
    `no_evidence` and the action goes on: containing blind at a reversible rung
    is the smaller harm.
11. **Every action has a maximum time.** Past it the actuator makes no further
    call, and what was done is recorded as partial.

### Alternatives

- **The wide selector always:** it isolates the healthy replicas of the same
  ReplicaSet (5 of 5 runs). Containment must reach the target and what recreates
  it, nothing else.
- **Scale the ReplicaSet to 0:** it deletes the target and its evidence.
- **Only detect the new UID:** the replacement keeps full network until a person
  acts.
- **Read the hash from the ReplicaSet's name:** the test policy admitted `rs`
  for an adopted ReplicaSet called `b0-handmade-rs`.
- **An unsigned release:** a compromised controller could free the suspect.

### Consequences

- On one node, a suspect with one replica stays isolated after its eviction: 40
  of 40 replacements, with none of 193,367 connection attempts and none of 95,843
  datagrams through. One run of three evictions in a row gave the same.
- A suspect with more than one replica can still escape isolation by getting
  itself evicted, and one behind an HPA can reach that state by itself, with CPU
  load before the promotion. This is declared, and detected while the session
  lives, not prevented.
- `spec.replicas` is 1 only when it is read. If someone scales the Deployment
  later, the new pods are born isolated, also with the Deployment paused; the
  verification reports it.
- A new pod template has a new hash and is not covered. Changing it needs API
  rights, and the pause holds the rollout.
- After the check before the action turns wide into narrow, admission still
  accepts the wide form for that session: a compromised actuator could isolate
  the healthy pods of the same ReplicaSet, never another workload's unless its
  template is identical. Accepted for M1 and declared in `SECURITY.md`.
- The granter also gains `get` on the session's Calico policy and `list` on
  those of the namespace, for item 7. Its lists are filtered by label and
  bounded; one that does not fit gives the narrow form or `unverified`.
- The granter can list the pods of the huntable namespaces. It could already
  read any of them by name, with its literal `env`.
- Suspension is not a boundary against another process with the same UID, which
  can send `SIGCONT` (ADR-013 item 3).

### Evidence and limits

Measured on 2026-12-14 and 2026-12-15 on the local kind cluster: one node,
Kubernetes v1.37.0, Calico v3.33.1 through `crd.projectcalico.org/v1`. The
probe inside the replacement cannot see the 47 to 68 ms in which its
interpreter starts; in the 20 runs whose Calico log was still available, the
endpoint was already programmed 57 to 101 ms before the process started. Not
measured: more than one node, eviction by node pressure, and the product's own
actuator, whose kind test is a criterion of TASK-016. The evictions were caused
from a `kubectl exec`, not by the pod's own process. In 2 of 10 runs the policy
took 178 and 400 ms to act after its creation, for a cause not investigated. The
admission test took the hash from the ReplicaSet's name; taking it from the
annotation, as decided here, is still to be tested.

### Amendment (2026-12-18): a replacement before the action, and admission in two policies

- **Status:** accepted (2026-12-18, by delegation of the lead maintainer)
- **Task:** TASK-016

**Item 1, a replacement is not another pod.** The wide form asked that no other
pod of the namespace carry the hash. Read literally, a suspect that gets itself
evicted between the promotion and the action leaves a live replacement with the
same hash, and the check right before the action turns wide into narrow: the
replacement, the pod that most needs the isolation, is not covered. Item 1's
condition "no other pod of the namespace has that label value", and its last
sentence on ended pods, now read: when `spec.replicas` is 1, the pods owned by
the same ReplicaSet, by UID, are the target and its replacements, not other
pods, whatever their phase. The wide form still needs every other condition of
item 1, and at most one of those pods may be live (neither `Failed` nor
`Succeeded`). Only live pods are listed for these conditions, so a suspect that
piles up ended pods cannot fill the bounded list and force the narrow form.
Two live pods of the same ReplicaSet give the narrow form, with that reason; this includes a pod under graceful deletion, still `Running`,
next to its replacement, which errs toward narrow.

An evicted target keeps its object and UID in phase `Failed`. The action then
still finds it and creates the wide policy, which covers the replacement; the
label and the suspension are `not_applicable`. No rung is verified: item 7
reports `pod_replaced_isolated`, never held, and a person is notified.

**Item 3, admission in two policies.** Measured on kind: with the contain Role
as parameter and `parameterNotFoundAction: Deny`, the API resolves the
parameter before the match conditions, so while no contain Role exists the
policy refused every Calico policy of the namespace, an administrator's
included, seen on `CREATE`. `DELETE` was not measured; if it behaves the
same, the runbook could not delete a session's policy after a revoke. Item 3
now reads:
- `bladerunner-isolation-policy` keeps the Role as parameter but matches only
  `CREATE` of an object that carries the label `bladerunner.io/session`. It
  checks that the label names the Role's session and admits exactly the two
  forms, the wide one only with the Role's hash. With no contain Role, or two,
  it refuses that object. Measured: 4 of 4 unlabelled policies admitted, 5 of 5
  labelled ones refused with no Role. Not measured yet: the refusal with two
  Roles.
- A companion, `bladerunner-isolation-shape`, has no parameter and matches only
  the actuator. On `CREATE` it requires the session label, the name
  `br-<session>-isolate` with the same session as the label, the types, the
  Deny rules and the order. So a compromised actuator can neither leave the
  label off to escape the first policy nor take another session's name, which
  that session's verification reads and its actuator could not delete. It
  refuses every `UPDATE` by the actuator, and a `DELETE` of a policy without
  the session label. The real bound on those two is RBAC: the actuator has no
  `update` or `patch` on Calico policies, and the contain Role lets it delete
  only `br-<session>-isolate` (ADR-015 item 5); the companion is a second
  check. Not measured yet: the companion as a whole.
- `deploy/kind/up.sh` checks both bindings and the parameter reference of the
  first.
- Neither policy checks anyone other than the actuator on `UPDATE` or `DELETE`
  of a labelled policy, and someone with rights on Calico policies can create
  `br-<session>-isolate` first. That was already so, and is detected by the
  verification of item 7 (`containment_lost`, or a policy that is not the
  one decided), not prevented.

The stored spec of a Calico policy carries `tier: default`, added by the CRD.
Comparing a policy with the one the actuator would write ignores that default.

### Amendment (2026-12-18, second): a suspension the suspect can undo by itself

- **Status:** accepted (2026-12-18, by delegation of the lead maintainer)
- **Task:** TASK-016

**What was found.** Tried in disposable containers against the suspend
program: before it is stopped, a process can arrange for the kernel to send it
`SIGCONT` later, with no running process of its own. A POSIX timer, a signal on
an `O_ASYNC` descriptor fired by outside input (shown with a FIFO written by
another UID; an established connection, see item 7, was not tried), a
parent-death signal, and an orphaned stopped process group all worked. A process that wakes, works for 2 ms and stops itself again
was in state `T` in 198 of 200 samples. Item 7 counted processes that are not
stopped at the instant of a scan, so it would have reported the suspension as
held while the agent kept working. A process of the same UID could also stop
the suspend program itself before its first signal, which then never ends, and
where `kernel.yama.ptrace_scope` is 0 the suspect can trace the pause process or
the suspend program (not tried: the test host has scope 1).

**Item 7 now reads, for a suspension:** held needs, in a scan that began after
the suspend container ended, no process of the pod that is not stopped, and,
against a baseline the sensor takes in its first such scan, no increase of any
thread's CPU time (`utime` + `stime`) and none of its voluntary or involuntary
context switches. Both counters are read and both must stay flat: CPU time
moves in ticks of about 10 ms, so work shorter than a tick can leave it flat,
while the context switches cannot. Any of these is `containment_lost`, while
the session lives:
- an increase of either counter;
- a thread or process that appears after the baseline, whoever started it
  (an `exec` by a person or a debug container included: a person is notified,
  which is the right answer while the agent is meant to be stopped);
- a baselined thread that vanishes, turns zombie or changes its start time,
  since its counters go with it;
- a process traced by anyone (`TracerPid` not 0), PID 1 included.

PID 1, the pause process, is checked for tracing and for its state, not for its
counters: it wakes to reap any child that exits, and such an exit is already
counted above. A pod with an exec probe (liveness, readiness or startup) starts
a process at every period, so
its suspension is `not_achievable`, with that reason. A wake that works and
stops itself again between the end of the suspend container and the sensor's
first scan is not seen: that gap, at most one sensor interval after the
container ends, is residual and declared (a heartbeat's period in fact: see the
amendment of 2026-12-20, second). The rest of item 7 stands.

**Items 5 and 6 gain:**
- The suspend program makes itself not dumpable before anything else, so a
  process of the same UID can neither trace it nor read its `/proc` entry.
- It refuses to vouch for the suspension (exit code of its own, never 0) when it
  sees a wake-up armed that it can detect: a POSIX timer whose signal is
  `SIGCONT` or `SIGKILL`, a descriptor with `O_ASYNC`, or any process of its UID,
  PID 1 included, that is traced. When `/proc/<pid>/timers` or `fdinfo` is
  missing or cannot be read, it also refuses: absence of data is not "nothing
  armed", and so is a scan of descriptors that exceeds its bound. On a kernel
  without the timers file the suspension is therefore never vouched for.
  Descriptors are read per thread, since a thread can have a table of its own.
  This is best effort: a parent-death signal and a directory notification
  (`dnotify`) are not visible from `/proc`. For the second, it also refuses
  while any process of its UID holds a directory descriptor open; the sensor's
  counters above are the backstop for both.
- The actuator bounds the wait for each suspend or resume container on its own
  clock (item 11). A container that has not ended by then, or ended killed, is
  `unverified`, and counts as a spent attempt; it never blocks the resume
  container.
- A pod whose node does not declare `ptrace_scope` of at least 1 gives
  `not_achievable` for the suspension, with that reason. In M1 the declaration
  is a setting of the deployment, not something the actuator can read.

**Consequences.** A suspension by `SIGSTOP` is not durable against the suspect
itself: the suspect can prevent it (exit codes that refuse) or undo it later.
It holds only while something watches, and after close, abort or TTL nothing
does (item 9). The boundary is the isolation, which comes first and stays. The
suspect can always force rung 2 instead of rung 1; this is declared in
`SECURITY.md`, not prevented.

### Amendment (2026-12-18, third): what a namespace user could undo

- **Status:** accepted (2026-12-18, by delegation of the lead maintainer)
- **Task:** TASK-016

Tried on kind: a user with the stock `edit` role in the namespace removed the
quarantine label and reopened a narrow isolation; in the wide form, also
removing `pod-template-hash` gave the original pod full network while its
replacement stayed isolated. A Calico policy with `Allow` or `Pass` at an order
below ours, or one written into another tier, which the CRD path allows without
tier rights, reopened the pod too. Detection by item 7 would come after the
fact. Two admission policies now prevent it in the huntable namespaces:
- `bladerunner-quarantine-label`: on a pod that carries
  `bladerunner.io/quarantine`, only the actuator may change or remove that
  label, and nobody may change or remove `pod-template-hash`. Members of
  `system:masters` are exempt, so the runbook can still release by hand.
- `bladerunner-calico-precedence`: a Calico policy in a huntable namespace that
  is not the session's own may not use a tier other than `default`, nor an order
  at or below ours. Members of `system:masters` are exempt; what they write is
  listed by the verification of item 7.

Global policies and other tiers created cluster-wide remain the
administrator's, and the verification still lists any policy evaluated before
ours. An isolation without a pin does not cover pods of a new template: the pins
of item 5 do, as part of `suspend`.

### Amendment (2026-12-19): the sensor's admission in two policies, a stale stopper, and the deadline of `suspend`

- **Status:** accepted (2026-12-19, by delegation of the lead maintainer)
- **Task:** TASK-016

**The sensor's admission, as with item 3.** Measured on kind: with the observe
binding as its parameter and `parameterNotFoundAction: Deny`,
`bladerunner-sensor-attach` refused every patch of `pods/ephemeralcontainers`
in a namespace with no observe binding, whoever sent it: the actuator's stopper
and resume (item 6, item 9), and an administrator's `kubectl debug` in every
namespace of the cluster. The API resolves the parameter before the match
conditions. It is now two policies:
- `bladerunner-sensor-attach` has no parameter, matches the controller only and
  pins the sensor's whole shape, its name `br-sensor-<session>[-<n>]` with a
  session id of the product's shape, one sensor per pod and the restricted
  namespace, as before;
- `bladerunner-sensor-target` keeps the observe binding as parameter, matches
  the controller only, checks the session's target pod and its own names, and
  allows when the namespace has none (`parameterNotFoundAction: Allow`). The
  controller's only right on that subresource comes from that same binding, so
  without one RBAC refuses its patch before admission (403, measured).

**Items 6 and 9 gain: a stopper that got old does not signal.** Measured on
kind: a stopper the suspect stopped stays in the pod, and the `SIGCONT` of a
later resume woke it; it then ran a whole stop, and the agent stayed stopped
after the release, whose exit 0 said otherwise. Before each signal the stopper
now reads its own age (its start time against `/proc/uptime`, so time stopped
counts) and, past 10 s or when it cannot tell, signals nothing and exits 10. Ten
seconds is twice its passes' bound and under the actuator's 15 s wait. Its
signals fall within 10 s of its own start, and that start can come at any time
after the attach, after the actuator gave up on it included: nothing on the
actuator's side bounds it (an image slow to start, a node under load; the
action's 35 s deadline can also end the wait before its 15 s). So the actuator
says `signal_sent` on every result after which a stopper may have run, a
timeout included, and the release re-reads the pod before it counts a resume
(below). A resume's exit 0 counts as
`resume_unverified` only once no `br-stop-*` of the pod is left that has not
ended; until then it is `resume_stopper_live`, a step not done.

**Item 11: the deadline of `suspend`.** Item 11 fixes no number. The action
`suspend` runs the pins, the label, the isolation and its verification and then
the stopper's whole wait, which the suspect can force by stopping the stopper:
it gets 35 s, the ordinary 20 s and the 15 s wait, with an engine wait of 41 s
and an order life of 50 s, in the same relation as every other action's 20 s,
26 s and 30 s. The other actions keep theirs. A policy's `containing_s` must
outlast that wait, or the session would abort while its actuator still works:
the loader and the policy schema refuse one under 42 s (TASK-016, b9). The
fourth amendment below raises that floor to 55 s.

### Amendment (2026-12-19, fourth): the HPA pin, the values of `suspension`, and what `containing` waits for

- **Status:** accepted (2026-12-19, by delegation of the lead maintainer, after
  the reviews of TASK-016 step b9)
- **Task:** TASK-016

**Item 5: the HPA is pinned.** ADR-013 item 1 stands as written: `suspend`
pins the Deployment, then the HPA (both directions of its behaviour
`Disabled`), then declares the ReplicaSet, and only then isolates. Measured on
kind without the HPA pin: a paused Deployment went from 2 to 4 replicas in
115 s under CPU load and from 1 to 3 in 4 s when the HPA's floor rose, with new
pods neither labelled nor suspended, while the evidence said rung 1. A pause does
not stop the HPA. The release of the HPA pin is not admitted to the actuator
until ADR-016 item 9's admission exists; until then a person releases it with
the runbook (`docs/runbooks/emergency-shutdown.md`, "What stays in place").
An HPA of the order's scope that the action could not pin (a refusal, a lost
answer, a pin that did not read back) adds `scale_not_pinned`: the stop still
happens, and it never counts for rung 1, only for rung 2 if the isolation held.
Raising the HPA's `minReplicas` above the current count is not held by the pin
(the HPA controller applies the floor before its behaviour): that needs rights
on the HPA and is undoing the containment, as item 7 of ADR-015 declares.

**Item 5: the values of `suspension`.** The evidence's `suspension` is one of
`verified` (a stop, and the check held), `not_achievable` (a precondition of
the stopper), `not_applicable` (the target ended), `failed` (the stopper was
refused, or the pod could not be read: nothing attached), `not_attempted` (the
isolation did not read back, so no stopper was attached) or `unverified`
(anything else, a stop that the check did not hold or with `scale_not_pinned`
included). Only `verified` is rung 1; any other with the isolation held is
rung 2, with the suspension's code as `suspension_reason`.

**Item 5: same authority, per role too.** The loader also refuses a
`signer_roles` entry that lists exactly one of rungs 1 and 2.

**Item 11: what `containing` waits for.** The containing deadline runs from the
authorization. Before `action_finished` the engine may send the cancels of
earlier orders left unanswered (at most 6 s: 2 s to start them, each with 2 s
to connect and 2 s to answer), then connects to the actuator to send the order
of `suspend` (at most 5 s, `CONNECT_TIMEOUT_S`), then waits up to 41 s for its
answer (`SUSPEND_WAIT_S`), and writes evidence around them (3 s of margin). The
floor of `containing_s` is the sum, 6 + 5 + 41 + 3 = 55 s, a named constant of
the loader that the policy schema repeats; a test fails if a summand changes
without it.

**Item 6: the node's `ptrace_scope`.** The deployment's declaration is checked
on the node: `kernel.yama.ptrace_scope` is not namespaced and a restricted pod
reads it, so the stopper reads it before a `stop` and, under 1 or unreadable,
signals nothing (exit 11, `suspend_not_achievable_ptrace_scope`). `cont` does
not check it. New stopper image digest.

### Amendment (2026-12-19, fifth): an earlier policy that may allow leaves the isolation unverified

- **Status:** accepted (2026-12-19, decided by delegation of the lead maintainer,
  after the security review of TASK-016 step b11)
- **Task:** TASK-016

**Context.** Item 7 verifies the isolation from the target's label and the exact
spec of the session's policy. Calico evaluates policies by tier and order and
stops at the first rule that matches, so a policy evaluated before ours decides
first. Measured on kind in the review: with an `Allow` at order 5 the isolated
pod opened 72 connections to its peer after the engine wrote that the isolation
held; without it, 0. `bladerunner-calico-precedence` refuses such a policy to
everybody but `system:masters` in a huntable namespace, so it takes an
administrator, or one made before the admission policy. The evidence only listed
it.

**Decision (item 7).** The isolation is `unverified`, with the code
`earlier_policy_present`, while a policy of the namespace that may apply to the
target, or to another pod of its ReplicaSet, is evaluated before ours and has any
rule that is not plainly `Deny` or `Log`. What cannot be interpreted counts as
allowing and as applying: an order or rules of another type, an action nobody
knows, and any selector but a conjunction of `label == 'value'` in which a pod
has that label with another value. A list of policies that does not fit is
`earlier_policies_unread`, unverified too. One that only denies is listed, as
before.

**Consequences.**

- It is not a loss: the policy of the session is in place. It is written
  (`containment_unverified`, or `containment_rechecked` in a later look), the
  session does not close as contained while it is there, and a look that finds it
  gone verifies the isolation again. TASK-016 step b16 will notify a person.
- It may be a false alarm (an `Allow` for a port nobody uses). A person reads it.
- The global policies, and the tiers the granter cannot read, stay a declared
  limit: its rights are not widened for them.

### Amendment (2026-12-20): after a signed release, rungs 1 and 2 need a signature

- **Status:** accepted (2026-12-20, decided by delegation of the lead maintainer,
  after the security review of TASK-026)
- **Tasks:** TASK-016, TASK-026

**Context.** ADR-007 makes rungs 1 and 2 automatic by policy in `enforce`, and
the detectors propose them. A suspect that goes on doing what it was contained
for is detected again seconds after a person signed its release, and the engine
would undo what that person signed. Stopping rungs 1 and 2 for good left no way
out in M1: another session on the same pod is refused while the sensor of the
first one lives (`sensor_running`, up to 4 h), and rungs 3 and 4 have no actuator.
What was detected while the pod was contained is what that person released: to
propose it again would add no fact.

**Decision (item 9).** From the moment a signed `release_containment` is
accepted, whether it ends complete, partial, not started or with no answer, rungs
1 and 2 need a signature in that session, which ADR-007 already allows. What is
detected is still written, and what was observed after the release is proposed;
what was detected before it is not, and stays in the evidence and in `hunt
status`. The decision is `propose_only`, with
`signature_required_after_release` and `signature_missing`, and a signed approval
runs it by the same path and with the same checks as rungs 3 and 4. One
signature is one containment: it does not make the rungs automatic again.
`release_started` and `hunt status` say so in `automatic`. A release that is
refused changes nothing.

**The same when the policy could not contain (item 9 too).** The engine runs a
proposal by itself once. When its tries to start it run out with nothing
authorized, or the action was authorized and did not hold or had no answer, that
proposal needs a signature (`signature_required_after_failure`). Repeating it
alone could apply twice what may be there; leaving it would let a passing failure
close every way to contain, as another proposal cannot open meanwhile. It holds
for that proposal: the next one is automatic. An action with no verdict is not
one of these: its session stays in `verifying`, where nothing is signed, and ends
by an abort or its deadline (TASK-036).

### Amendment (2026-12-20, second): how long what escapes a stop can go unseen

- **Status:** accepted (2026-12-20, a correction after the security review of
  TASK-014)
- **Tasks:** TASK-014, TASK-016

The second amendment of 2026-12-18 says that what runs after the suspend
container ends and then stops by itself goes unseen for at most one sensor
interval (2 s). That is wrong. The sensor scans every 2 s, but it sends a
heartbeat only when what it would say changes, or 30 s after the last one. A pod
that was running before the stop and goes on running gives the same reason
(`not_stopped`), so nothing is sent until then. The gap is a heartbeat's
period and one scan: 32 s with scans that take no time, and a slow one adds its
own. What still runs when that heartbeat is due is `not_held`. When `held` is
said the pod is stopped, and a wake after it is seen.

It takes a process that escapes a suspend container that saw everything
stopped. Nothing else of item 7 changes.

**Policy.** The default `signer_roles` give `operator` and `security` the right
to rungs 1 and 2, one person. The thresholds and the ceiling on declared verdicts
of those rungs do not change (ADR-012).

**Consequences.**

- A released suspect that attacks again runs until a person signs. The person who
  released it must look at `hunt status` and at the proposals.
- The right also lets a role sign a skip from rung 0 to rung 2, which the default
  policy had left to nobody.

## ADR-017: CCHIA inside deployed sessions

- **Date:** 2026-12-19
- **Status:** accepted (2026-12-19, by delegation of the lead maintainer of
  2026-12-18)
- **Tasks:** TASK-034 (M1-D, CCHIA inside deployed sessions), TASK-013 (CCHIA
  ingestion), TASK-024 (controller). Amends ADR-014's table of identities and
  the lifecycle of TASK-011; keeps the amendment of ADR-009 of 2026-12-10.

### Context

- TASK-013 made CCHIA a library: `CchiaAssessor` runs the CCHIA Security
  Compiler before and after a session and seals its output in `cchia/before/`
  and `cchia/after/` (ADR-009, amendment of 2026-12-10). No deployed session
  runs it: `EngineSessions.open` builds its sessions without an assessor, the
  image carries neither CCHIA nor its venv nor a `kubectl`, and the engine
  container holds no ServiceAccount token (ADR-014), so CCHIA's cluster
  collectors would have no credential.
- In the library the before-pass runs in the `HuntSession` constructor. In the
  engine that constructor runs with the registry's lock held: a CCHIA run of up
  to 120 s would stop `status`, `record` and the sweep of every session.
- An observe session has no normal close. In `observing`, `session.close` is an
  `abort` with detail `operator_close`, and an abort never runs the after-pass,
  so a deployed observe session could never have `cchia/after/`. The
  technical specification (v2, section 12) runs CCHIA "before and after each
  hunt"; on 2026-12-13 the lead maintainer decided that the after-pass goes in
  `hunt close`, within the session's TTL and RBAC, and that abort and TTL stay
  without an after-pass.
- The channel's deadlines do not fit a CCHIA run: `bladerunner-ctl hunt close`
  waits 5 s, the controller relays every plain command to the engine with 5 s,
  and `hunt start` already spends up to 140 s of its 150 s.

### Decision

1. **The credential: a token of `bladerunner-cchia` requested by the granter.**
   The granter gets one new right: `create` on `serviceaccounts/token` with
   `resourceNames: [bladerunner-cchia]` in `bladerunner-system`. A new granter
   order `cchia_token` (HMAC with `K_grant`, the same envelope, expiry and
   single-use nonce as the other granter orders) makes it issue a
   `TokenRequest` for the ServiceAccount `bladerunner-cchia` with
   `expirationSeconds: 600` (the API's minimum), one token per run, and a
   `boundObjectRef` to the controller's pod that the granter reads from the
   API, never from the order; it refuses a returned `expirationTimestamp`
   past what it asked plus a margin. The answer carrying the token is
   encrypted and authenticated (AEAD with a key derived from `K_grant`) and
   bound to the order's nonce, so it can be neither read on the pod network
   nor replayed nor swapped; it never reaches a log or a refusal's text. The
   token is written into a kubeconfig of mode 0600 that only that run's CCHIA
   reads (item 8), with the cluster's fixed `server` and
   `certificate-authority-data`, one context, no `exec`, no `auth-provider`
   and no `insecure-skip-tls-verify`, one file per session and run, deleted
   when the run ends whatever the outcome. The token never enters the
   evidence, the log or the controller container. Discarded: a separate
   `bladerunner-cchia` Deployment that the engine invokes (a second pod, its
   output copied back as a validated archive: more than item 8 needs);
   collectors off in the deployment (almost every check would be
   `NOT_ASSESSED`); CCHIA in the controller container with the controller's
   token (third-party code with a token that can patch ephemeral containers).
2. **Its rights: a Role per session, no static Role.** At each open the granter
   creates the Role `br-<session>-cchia` in the target's namespace, with the
   `get` and `list` rules of `rbac-cchia.yaml` (pods, deployments, replicasets,
   statefulsets, daemonsets, jobs, cronjobs, roles, rolebindings; `list` takes
   no `resourceNames`), and a RoleBinding to `bladerunner-cchia`, both with the
   session label and the expiry of the observe binding. They are revoked with
   the session's other bindings on close, abort and TTL, regranted on a signed
   extension, and the reaper deletes them by label and expiry like the others.
   The static Role and RoleBinding `bladerunner-cchia-read` are deleted. The
   `bladerunner-session-role` policy admits this third shape only (its exact
   rules, the session label, an expiry at most 8 hours ahead), and
   `bladerunner-session-rolebinding` admits a cchia binding only to the Role
   `br-<its session>-cchia` and the subject `bladerunner-cchia`. The
   emergency-shutdown runbook deletes every `^br-hs-[0-9a-f]{16}-cchia$` Role.
3. **A normal close for observe: the lifecycle event `close`.** The table gains
   `(observing, close) -> closed`, from `observing` only: a pending proposal is
   not closed, it is rejected first or aborted. `HuntSession.close(actor)`
   takes it, and since `close` is not an abort or an expiry it runs the
   after-pass. In `observing`, `session.close` in the engine takes `close`
   instead of an `abort` (the answer still says `closed_by: "close"`); in the
   other open states without an action it is still an `abort` with detail
   `operator_close`.
4. **The before-pass: synchronous, short and outside the registry's lock.** The
   engine builds each session without running the before-pass and calls
   `HuntSession.assess_before()` after it releases the registry's lock and
   after it has asked for the session's grants. Its deadline in the deployment
   is at most 20 s (`before_deadline_s`) and, like the after-pass's, never past
   the remaining TTL minus the margin (`ttl_short` below 10 s); a run that does
   not end in time is killed and recorded as `cchia_unavailable` with reason
   `timeout`, declared, never "clean". The library keeps running the
   before-pass in the constructor by default. A session that closes before
   its deferred before-pass ran records why for that phase too
   (`cchia_unavailable`, `phase: before`, reason `aborted`, `expired` or
   `closed`).
   While a pass runs, every entry point of the session that takes its lock
   refuses a call from another thread at once, before it is accepted, and
   again while it waits for the lock (`SessionBusy`, never a definitive
   rejection: callers that take a rejection as final never see it); the
   engine answers it `session_busy`, which the controller relays and
   `bladerunner-ctl` explains. Only `abort` gets through, without a lock. A
   step of an operation already accepted (an observation's later steps, the
   granter's answers) is never refused: it is handed to the pass, which runs
   it as soon as the assessor returns, before anything else is written. So a
   CCHIA run never holds the engine socket's connections, nor the policy
   engine's thread. The observations refused meanwhile are counted without
   the session's lock (count, first and last time, kinds), and as soon as the
   pass ends, before its own event and the seal, the session writes an
   `observation_gap` event (reason `cchia_assessment`, the counts and the
   pass's window): no window of a session is lost silently (rule 5).
   The granter's answers are recorded until the seal, a close waiting or
   running its after-pass included; a late regrant answer is recorded from a
   thread of its own, so the sender never waits for a pass. No regrant leaves
   once a close begins its passes. Regrant answers of a session are recorded
   in the order the sender handed them on.
5. **The after-pass: in `hunt close`, bounded by the TTL.** Its deadline is the
   smaller of `after_deadline_s` (at most 120 s) and the session's remaining
   TTL minus a margin of 5 s, on whichever clock is shorter. If that leaves
   less than 10 s, it does not run: `cchia_unavailable` with the new reason
   `ttl_short`, and the session closes and seals. The assessor takes the
   deadline per call. The channel waits for it: `bladerunner-ctl hunt close`
   waits `CLOSE_DEADLINE_S` (150 s), the controller relays `session.close` with
   its own `CLOSE_DEADLINE_S` (135 s), and relays `session.open` with 25 s (its
   5 s plus the before-pass). The servers of the two sockets bound only the
   reading of a request, not its handler, so they need no change; a long close
   holds one general connection, and the reserved slots still take an abort.
   A close that finds observations in progress waits for them, without the
   lock, at most `CLOSE_WAIT_S` (5 s), then runs the after-pass and seals in
   its own thread and answers only then; past that wait it aborts
   (`close_deadline`, recorded with the close) and answers `close_deadline`,
   and the session seals once they end. The engine revokes a closing
   session's bindings only after its after-pass and seal
   (`after_pass_pending`). The relay's 135 s covers 5 + 120 + 10. A second
   close meanwhile answers `session_busy`; an abort ends the close's wait at
   once.
6. **An abort kills the run and never waits for it.** Each session holds a
   cancellation event that `abort` sets without the lock, as it already
   cancels the decision's token. The assessor passes it to `runner.run`, which
   waits for CCHIA in short slices and, when it is set, kills CCHIA's whole
   process tree (the job object on Windows, the group and the descendants in
   `/proc` on Linux) and returns the outcome `cancelled`. A pass cut that way
   is recorded as `cchia_unavailable` with reason `cancelled`; when it was the
   after-pass of a close, the close's transition lists the abort in
   `also_requested`. An abort or a TTL expiry still never starts an
   after-pass: `cchia_unavailable` with reason `aborted` or `expired`, as
   before.
7. **Scope.** TASK-034 in `TASKS.md` holds this work. CCHIA still feeds neither
   the policy engine nor any actuator: its output is evidence and nothing
   reads it to decide.
8. **Where CCHIA runs: a container of its own.** Once it has collectors CCHIA
   parses objects of the suspect agent's namespace, so a parser bug becomes
   code execution; with the engine's uid that would be `K_act` and `K_grant`
   (signing orders to the actuator and the granter: the kill switch, held by
   third-party code) and the evidence of every session. So before any
   collector or any other hostile input, CCHIA runs in its own container of
   the controller pod: a uid of its own, no key volume (`K_act`, `K_grant`,
   the signer) and no evidence volume mounted, a read-only root filesystem,
   writing only the run's folder (`run/`) and its output (emptyDirs of that
   container), receiving the run's order on a socket of its own. The engine
   then validates that output (regular files only, the byte limit, the
   schema) and copies it into the session's evidence. Until that container
   exists (e4, lane Le-B, with the collectors), the deployment ships with no
   `cchia` section: CCHIA is off and the engine's `status` says
   `cchia: "off"`. Until then the engine refuses to load a `cchia` section
   (`settings.CCHIA_OWN_CONTAINER`, a `ConfigError`), whatever the ConfigMap
   says. The in-engine mode (`CchiaAssessor` in the engine process) is only
   for the library and the tests.
9. **CCHIA's output is bounded.** A run's output and the run's folder (its
   working directory, `--target` and its temp folder) may hold at most 64 MiB
   of regular files (`MAX_OUTPUT_BYTES`) and 10 000 entries (the evidence's
   own limit), measured every 0.25 s by a thread apart from the cancel and
   once when it ends; a folder that cannot be read counts as over. Past
   either the run is killed. The store checks the size again when it hashes
   the output, and an engine's store charges it to the evidence quota
   (`EvidenceQuota`). Over any of them, the output is removed and never
   sealed, not even in part: `cchia_unavailable` with reason
   `output_too_large`. Refused outputs and the run's folder are removed with
   `shutil.rmtree` (descriptor-based on Linux) within 5 s each; what is left
   is declared (`output_removed: false`) or logged. The bound is soft between
   two measures, and only what CCHIA is given to write is measured: the
   parent of the run's folder is not, and in the in-engine mode (library and
   tests) CCHIA can write there, or anywhere its uid may. Only CCHIA's own
   container (item 8, e4) confines its writes to the run's folder and its
   output.

**The image.** CCHIA ships in the `bladerunner` image: the submodule's
`seguridad-ia-cchia` folder at the pinned commit, copied to `/opt/cchia`
(read-only, owned by root); its venv at `/opt/cchia-venv`, installed from
`requirements-cchia.txt` with `--require-hashes --no-deps --only-binary=:all:`
(no source build); and `kubectl` linux-amd64 at `/opt/cchia-bin/kubectl`,
downloaded and checked against the sha256 of the tool lock
(`spikes/containment/pins.json`, the same pin as `cchia/k8s_pins.json`), owned
by root, 0755. The pin is enforced by the build, not only by the tests:
`deploy/images/bladerunner/cchia.sha256` lists the sha256 of every blob of the
skill folder at the pinned commit and `cchia.text` the text files among them
(both written by `scripts/cchia_image_pin.py`, checked by a test against git);
the build gives those text files the commit's LF back, then requires every
file to match and nothing else to be in `/opt/cchia`, so another commit or a
file left inside the folder fails the build. `.dockerignore` also keeps
`.tools/` (the kind cluster's kubeconfig and signer) and any `.env*` out of
the context. The engine's configuration gains an optional `cchia` section
(`python`, `entry`, `kubectl`, `collectors`, `before_deadline_s`,
`after_deadline_s`); `python`, `entry` and `kubectl` may name only the image's
installed paths under `/opt` (root's, never writable by the engine). Without
the section the engine builds no assessor, and its `status` says
`cchia: "off"`, never that a session was assessed clean.

### What changes in ADR-014's table

| Piece | Identity | May (new or changed) |
|---|---|---|
| engine | no token, as before | Receives, per CCHIA run, a short-lived token of `bladerunner-cchia` from the granter (`cchia_token`, authenticated with `K_grant`, the answer encrypted and bound to the order's nonce); hands it only to the CCHIA container's run, in a 0600 kubeconfig for that run; never runs CCHIA itself once it has collectors |
| CCHIA container (new, in the controller pod) | own uid, no token mounted, read-only root | Runs one CCHIA pass per order with that run's kubeconfig; writes only its own output emptyDir; mounts no key, no signer and no evidence |
| granter | SA `bladerunner-granter` | Also: `create` on `serviceaccounts/token`, `resourceNames: [bladerunner-cchia]`, in `bladerunner-system`; creates and deletes the Role `br-<session>-cchia` and its binding, pinned by the two admission policies |
| CCHIA (new row) | SA `bladerunner-cchia` (`automountServiceAccountToken: false`, no pod runs as it) | At rest: nothing. Per session: `get` and `list` in the target's namespace on what CCHIA's collectors read, never `secrets`, never a verb that writes |

### Consequences

- An observe session now ends with `cchia/after/` on `hunt close`; abort and
  TTL expiry do not, as before.
- `hunt start` may take up to 20 s more, inside its 150 s; the time from a
  start to observing, which the arena measures, grows by the before-pass.
- `hunt close` of an observe session may take up to `after_deadline_s` plus the
  seal; the operator sees the answer only then.
- `hunt close` may answer `close_deadline`: the session was aborted on the
  record and seals once its observations end.
- Observations that arrive during an assessment of their session are refused
  at once (`session_busy`), not queued behind it, and the session declares
  them in an `observation_gap` event when the pass ends.
- The image grows by CCHIA, its venv and `kubectl`: from 219 MB to 307 MB
  (`docker image inspect`, 309 MB with the line-ending pass), of which `kubectl`
  is 59.5 MB, the venv 7.4 MB and the skill folder 1.3 MB (`docker history`).

### Residual risks

- The token can outlive a short session (its minimum is 600 s): without the
  session's RoleBinding it has no rights, and the reaper removes that binding
  at the session's expiry plus 15 s.
- The engine, which has held no token until now, holds one for the duration of
  a run, only to pass it on. A compromised engine already holds `K_act` and
  `K_grant`; the token adds only read rights in one namespace for one session.
- CCHIA is third-party code that runs with that token; it runs from its own
  venv, with `-I`, a minimal environment and an empty target, and its output is
  hostile data. Run in the engine (the library and the tests only, item 8) it
  could read the engine's keys and write any session's evidence: that is why
  no deployment turns it on before its own container exists.
- With collectors the output holds pod specs, `env` values among them, which
  can be the target's secrets: it is passed through the evidence's redactor
  before it is sealed (e4).
- The output's 64 MiB per run still adds up across sessions; the evidence
  quota bounds the sum.
- `kubectl` is a third-party binary in the image, pinned by sha256 (Apache-2.0).
- Known gaps of the process-tree kill (a grandchild that escapes the job in its
  first instant on Windows; on Linux a double fork with `setsid`, which outlives
  both a normal end and a cancellation and is reparented to the container's
  PID 1) are those of TASK-013: the whole tree is killed except such a double
  fork. CCHIA's own workers do not do it (`start_new_session`, no double fork),
  and in its own container (item 8) a survivor holds no key.

### Requirements for e4 (before any collector)

- CCHIA in its own container (item 8); the deployment's `cchia` section only
  then.
- `expirationSeconds: 600`, one token per run; the returned
  `expirationTimestamp` checked against it.
- `boundObjectRef` read by the granter from the API (or the downward API),
  never from the engine's order.
- The token's answer encrypted and authenticated, bound to the order's nonce.
- The kubeconfig with fixed `server` and `certificate-authority-data`, one
  context, no `exec`, no `auth-provider`, no `insecure-skip-tls-verify`; no
  `HOME` and a single `KUBECONFIG` path in the run's environment; deleted in a
  `finally`, `cancelled` and `timeout` included, with a test.
- One kubeconfig per session and run, readable by that run only: no session's
  run can read another's.
- The per-session Role: `get` and `list` only, no `watch`, no `secrets`,
  `configmaps`, `pods/log` or `pods/exec`, no `resourceNames` on `list`; it
  expires with the session, is revoked on close, abort and TTL, the reaper
  finds it by label and name, and the admission policies admit exactly that
  shape. The granter refuses `cchia_token` without a live cchia binding, and a
  before-pass without the token records `no_credential`, never "no findings".
- The output with pod specs passes the evidence's redactor before it is
  sealed, within the byte limit and the quota.
- The worst case of `hunt start` recomputed, with a test, once the before-pass
  waits for its token.
- CCHIA's container writes only the run's folder and its output; the rest of
  its filesystem is read-only.
- A strict size cap on what a run writes: the `sizeLimit` of the volume that
  holds the run's folder and its output, besides the meter.
- The relay's budget with an explicit margin: the cleanup and the discard
  (`CLEANUP_S + DISCARD_S`) taken out of the run's deadline, or
  `CLOSE_DEADLINE_S` raised; `tests/test_controller_ctl.py` updated to
  include them with that margin.

### Amendment (2026-12-19): the credential, the runs and what is sealed

- **Status:** accepted (2026-12-19, by delegation of the lead maintainer)
- **Task:** TASK-034

Found while building e4, and measured on kind (Kubernetes v1.37.0): the API
server refuses item 1's `boundObjectRef` ("cannot bind token for serviceaccount
"bladerunner-cchia" to pod running with different serviceaccount name"); the
same request without it is accepted.

1. **The token is not bound to an object** (item 1). It lasts 600 s, the API's
   minimum, and has rights only while the session's cchia RoleBinding exists:
   the granter issues none without that binding, and close, abort, TTL and the
   reaper remove it. The granter needs no right to read the controller's pod.
   Lost: the token does not die with the pod. Discarded: binding it to the node
   (the node outlives the pod) and to a Secret of the session (the granter would
   have to write Secrets).
2. **The AEAD is a reviewed library's** (item 1): AES-256-GCM of `cryptography`,
   with a key derived from `K_grant` per answer and the order's id, nonce and
   session as associated data. No cipher of our own. The cost is one compiled
   dependency in the image, pinned by hash and covered by the dependency audit.
3. **One run at a time** (item 8). CCHIA's container has one uid, so two runs at
   once could read each other's kubeconfig. A run waits its turn within its own
   deadline; if it does not get it: `cchia_unavailable`, reason `busy`. Before a
   run starts, no process of an earlier one may be left in the container: what
   is found is killed, and if any survives the container refuses the run
   (`leftover_process`) and exits, so that the kubelet starts it afresh.
4. **Who holds what** (item 8). The container's uid is 10003. The engine sends
   the credential over the container's socket, and the container writes the
   kubeconfig (0600) in a memory volume that only it mounts. The output goes to
   another volume, which the engine mounts read-only; the container makes it
   readable to the engine only after the run's process tree is dead, and deletes
   it when the engine says it has copied it, and before every run. Both volumes
   have a `sizeLimit`.
5. **What is sealed is the redacted output.** The engine copies the output under
   its limits, checks CCHIA's own manifest against the original bytes, then
   redacts each JSON file and seals the redacted one; the events come from the
   redacted files. A record of the engine lists, for each original file, its
   size, its sha256 and whether it was sealed redacted or withheld. A file that
   is not JSON, or that the redactor cannot process within its limits, is
   withheld: never sealed raw. If ingestion needs a withheld file:
   `cchia_unavailable`, reason `redaction_failed`, never "no findings". CCHIA's
   manifest therefore does not match the sealed files; the engine's record says
   so.
6. **The relay's budget.** The cleanup and the discard (`CLEANUP_S + DISCARD_S`)
   come out of the run's deadline; `CLOSE_DEADLINE_S` does not change.

### Amendment 2 (2026-12-19): CCHIA is off by default in M1

- **Status:** accepted (2026-12-19, by the lead maintainer, on the coordinator's
  recommendation)
- **Task:** TASK-034
- **Changes:** what was asked on 2026-12-13 (CCHIA in the deployed sessions).
  The code stays integrated and tested; the default changes.

**Context.** Containment must always work. CCHIA reads objects the suspect
wrote, and in M1 its container shares the network of the controller pod, so it
reaches the granter and the actuator from the one address they admit. If a
hostile object ran code in it:

| It can | It cannot |
|---|---|
| Make about half of the orders to the granter and the actuator fail during its run (up to 120 s), a containment or a cancel included, which are sent once | Sign an order |
| Read the metadata of the session's namespace and send it out | Read a key |
| Falsify or prevent its own assessment | Touch the evidence |

Orders served in the reviewer's simulator, with 40 clients that connect again as
soon as they are cut, on both ports:

| | Granter | Actuator |
|---|---|---|
| Before the receivers' fix | 4 of 48 | 2 of 48 |
| After it | 25 of 46 | 25 of 46 |

This is a simulation on a development machine, not a measurement in the cluster.

**Options.**

- **A. Off by default; a pod of its own in M2.** Integrated and tested; whoever
  turns it on accepts the written risk.
- **B. On, with the risk declared.** A containment could fail during a run.
- **C. A pod of its own already in M1.** The safest, with more work and another
  round of review.

**Decision: A.** One line of the deployment turns CCHIA on (the `cchia` component
of the kustomization, `docs/deployment.md`). Off means that its container does not
run, that the granter makes no Role or RoleBinding for its account, issues it no
token and has no right to create one, and that the engine runs no pass. Three states stay apart in the evidence:

| State | Event |
|---|---|
| Off | `cchia_off`, `status: not_run`, `reason: disabled_by_configuration` |
| Unavailable | `cchia_unavailable`, `status: no_evidence`, with its reason |
| Run | `cchia_assessment` |

**What is lost.** By default an M1 session brings no CCHIA assessment. It must be
shown as "CCHIA: not run", never as "no findings".

**When it is reviewed.** In M2, when CCHIA has a pod of its own, or when the
receivers tell the engine apart before they give a connection a handler.

## How to add an ADR

Number them sequentially, status `proposed` → PR → `accepted`.
