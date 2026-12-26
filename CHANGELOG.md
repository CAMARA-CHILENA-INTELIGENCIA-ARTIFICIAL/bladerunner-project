# Changelog

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning: [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- A warning when the detector profile declares a `prefix` credential path with no `names`: the engine
  and the controller name those paths in their log as they load the policy. With no working folder, a
  bare file name under such a path can be `not_detected`. No verdict changes.
- Two test Deployments for rungs 1 and 2 (`deploy/k8s/test-agent/workloads`, TASK-016), outside what
  `up.sh` deploys: one that can be suspended, with an HPA, and one that cannot, because it has probes.
- The emergency-shutdown runbook reads what the contain Roles name before each pass that deletes them,
  not once: one that a compromised process asks for again while the runbook runs is named too. It
  ends NOT complete whenever kubectl does not answer one of its questions (a failed list of the pods
  was read as "none left"), shows what the cluster says, kubectl's errors included, escaped, gives only
  plain names to a command (a Flux `targetNamespace` with a newline made it suspend another's
  Kustomization), names the pods with a stopper, and prints what is left in the order to undo it. The
  admission policies refuse a finalizer on a session's Role or binding, and a uid that is not one.
- The operator's notice (TASK-016, D41): `operator_notice` in the evidence, a line of the engine's log
  and `notice` in `hunt status`, for each action of rungs 1 and 2 that is authorized and that ended,
  contained or not, a proposal that waits for a signature, a loss or a doubt of what held
  (`earlier_policy_present` included), the end of a release, a sensor left in the pod, detectors that
  fail and a proposal that no signature can run, with what is left `todo`: to look at the pod first, and
  a release only after one that was not whole. One that fails is `operator_notice_failed`, and the action
  goes on. Nothing waits for the log: every line of each process goes through one bounded queue that
  another thread writes, the lines dropped are counted (`log_lines_dropped` in the engine's `status`; a
  notice's is `operator_notice_failed`, `not_logged`), and a process ends though its log is stuck. `--request` says on stderr
  what does not hold before anybody signs. No channel outside the cluster yet (TASK-032).
- The policy that an installation takes names no honeytoken, workload or rule of the arena (TASK-027):
  they are in `arena/detectors.json`, which only kind mounts. The arena's code is out of the package.
- The product's policy names no API server (TASK-026). Until this cluster's is declared
  (`apiserver_endpoints`, and `apiserver_direct_endpoints`, a new field, for the ways without its
  Service), or if `credential_paths` does not cover the service account's token, detector 1 has no
  evidence (`no_apiserver_profile`, `no_credential_paths`), and the engine's log says what is missing
  of the API server. A connection to a direct endpoint's port at an address nobody declared is no
  evidence either (`apiserver_port_elsewhere`).
- The arena's scenario 2 expects `no_evidence` of detector 1 when all it could not read is what our own
  stopper ran (`own_stopper`), never counted as a negative. The schema of a baseline is 3 (TASK-027).
- An optional check on kind with a real Flux (`tests/integration/flux_kind.py`, not in the gate): the
  containment stays through its reconciliations, and in the control, without the annotation, Flux
  undoes the HPA's pin where Git declares `behavior`.
- The arena's demo (`examples/arena_demo.md`, TASK-027), judged by its sealed evidence, and
  `scripts/verify.py --arena-only`. The integration tests' row has up to 120 min, and the
  `integration` CI job 240 min.
- Flux does not undo a containment (TASK-016, ADR-016 item 8). On a Deployment or an HPA with both
  labels of a Flux Kustomization, the patch that pins it also sets
  `kustomize.toolkit.fluxcd.io/reconcile: disabled`; the grant declares it before any action
  (`gitops_object_held`, or `no_sign_of_flux`). One that was there is kept and never removed. The
  signed release gains the step `gitops`, before the pins, and removes only what the evidence says
  is the session's. `bladerunner-actuator-writes` admits that key and value with a pin only, and
  its removal. `gitops_reverify_s` (120) in `policies/policy.json`, a new required field, is when
  the evidence says whether those pins held. Helm, Argo CD and others: `not_achievable`, a person's
  step. An annotation that may be the session's, because the answer of a suspension was lost, stops
  the release (`gitops_release_prior_unknown`) whatever the labels or a later suspension say. Kind
  tests `tests/integration/test_gitops_kind.py`, without Flux.
- The pod sensor reports a destination, port and state again when another connection to it appears
  (TASK-014), so the same attack after a signed release is seen and proposed: at most once every 60 s
  each, after the new connections in the cap of a scan, and at most 64 and 16 a minute more in a run.
  That bound, once reached, is in `limits_reached` of `hunt status`, and after a release a detector
  that found nothing says `no_evidence` (`repeat_cap_reached`) and the operator has a notice, once
  per release, to look at the pod.
- A use from before a signed release that the detectors looked at after it no longer puts off the
  proposal of the same attack by five minutes.
- With no room for more detections, `hunt status` says `capped` and the evidence `detectors_capped`,
  not `failed` and `detectors_failed`: nothing failed.
- The pod sensor sends its first heartbeat at its first scan, not 30 s later: a suspension made right
  after the attach had none from before it and was `unverified`.
- An action that hangs cannot keep a session open (K16, `tests/integration/test_hung_action_kind.py`).
- Before hostile agents run (TASK-026, D25 and D26). The controller refuses a pod that runs with uid,
  gid or group 61000, as the kubelet reports it (`target_runs_as_sensor_uid`), or whose identity is not
  known (`target_identity_unknown`, a pod that has yet to run included), and looks again once the
  sensor is attached. The sensors' limits are charged in the evidence's 4 KiB blocks, with part of the
  pod sensor's 50 MB, and a rate of their own, kept for heartbeats and inventories. An engine that
  starts revokes the sessions a dead one left open, lists them in `status` (`orphans`,
  `orphans_total`) and ends their evidence with `engine_restarted`, unsealed (ADR-009 amendment). The
  evidence and each inventory name the uid of the pod the sensor was attached to.
- The sensor's log is read only from the pod the attach patch tested and from its ephemeral container:
  a pod made again with a normal container of that name is `target_gone`, and no line of it is recorded.
  A target that is restarting when an extended session changes its sensor is waited for (DEGRADED
  `extension_sensor_delayed`) before the loss is declared. One that ends its process when it sees the
  sensor does not stop the hunt where the kubelet goes on saying who ran (v1.37). A sensor that was attached
  and not confirmed no longer looks like a hunt that attached nothing: at the open the answer and the
  evidence are `sensor_left_attached`, and at the hand-over the sensor already in the pod is confirmed
  and used, with no second patch, and only if it is the container that was sent.
- A suspect cannot take the heartbeats from its hunt. Only those at the sensor's rhythm are charged to
  their reserve (18 MB in all with the inventories'), one that was dropped leaves the suspension
  `unverified` until the next, and the controller sheds the `exec` and `net` lines of a flood over the
  session's rate (DEGRADED `events_shed`), so that they do not come late.
- The kind tests that end the engine are a group of their own (`engine_death`) and a row of the gate,
  `engine death`, with `--require-integration` and `--integration-only`: `NOT RUN` does not pass.
- The signed release of a containment (TASK-016, ADR-016 item 9): `hunt release`, with a signature
  of a role that has the new right `release_containment`, checked by the engine; the controller
  only relays it. The actuator sends `cont`, deletes the isolation policy, removes the label and
  puts the Deployment and the HPA back to the values in the evidence, in that order, and stops at
  the first step whose effect it does not see (`release_partial`, with the steps done). A new
  attempt needs a new signature and does not repeat what is done; a replaced pod leaves its own
  steps `not_applicable`. Complete, the verified rung is 0 and the watch is disarmed. `hunt status`
  shows `release`. The admission policy `bladerunner-hpa-pin` admits the HPA's pin only from the
  values the granter wrote into the contain Role, and its return only to them. Kind tests K10 and K11
  (`tests/integration/test_release_kind.py`).
  A pod with a deletion under way keeps its isolation until it is gone from the API
  (`resume_pod_terminating`; the pod is read again right before the policy goes,
  `isolation_policy_kept_pod_terminating` or `..._pod_unread`): in kind, a process whose main
  thread ended outlived its pod's deletion, and with the pod in `Terminating` and the policy gone
  its open connection had the whole network again. With the wide form, which also isolates the
  pod's replacements, the ReplicaSet must say for its current generation that none of its pods is
  being deleted (`status.terminatingReplicas` 0), else `isolation_policy_kept_replicas_terminating`
  or `..._unknown`. The runbook says how to end such a process from the node.
  After its review: a pin whose answer was lost is never taken for absent (`uncertain` in the order);
  an HPA with one direction still held is not free (`hpa_partly_disabled`);
  a deleted record has its own code (`*_record_missing`); a change of the replicas or of the HPA's
  bounds is left and said; a close refuses a containment lost or in doubt and answers how each one
  stands; no bytes to sign are given in `verifying`; a session that closes during a release writes
  that its end is unknown; after a lost answer what may be in place is still looked at; and a release
  whose thread does not start ends as not done.
- The real verification of a containment (TASK-016, ADR-016 item 7), by two sources that are not the
  actuator and with two answers, never one `held`. The granter reads the containment again on a new
  signed order, `check_containment` (read-only; its Role gains `get` and `list` on Calico network
  policies): the target by uid, phase and label, the policy in the form decided, the other live pods
  of its ReplicaSet, the policies evaluated before ours, the stopper, the sensor and the pins. The
  suspension needs also two stored heartbeats after the stop with nothing run. Rung 1 needs both;
  the isolation alone is rung 2, and whatever is missing, late or partial is `unverified`. An action
  that applied nothing is never a verified rung. `containment_verified` gains `isolation_code`,
  `notes` (`established_connections_may_persist`), the replacement pods and the earlier policies.
  While the session lives the engine looks again every 15 s and writes `containment_lost` once per
  cause (a process that woke, a restart, a deleted or edited policy, a replaced pod, a pin undone)
  and `containment_rechecked` when what can be said changes; after a loss the session cannot close
  as held. The deployed engine uses it in the place of `NoContainmentChecker`.
- After its review: a containment that the last look could not verify whole does not close as
  contained, and `containment_active` says `unverified` with its `doubt`; `proposals show` and
  `session.status` show the losses and doubts of each containment to whoever signs the next rung; an
  earlier network policy that may allow traffic leaves the isolation `unverified`
  (`earlier_policy_present`, ADR-016 amendment); a missing ReplicaSet or a list too long leaves only
  its own fact unknown; a heartbeat stored twice is one scan; a reading that fails is asked again;
  the policy's `verifying_s` is 90 s at least. `bladerunner-reserved-exec` refuses everybody an exec
  in or an attach to a `br-*` container, and the pod sensor is not dumpable (new image digest).
  Then: each short wait of a verification has its own time, so a start nobody knows takes nothing
  from the pod that replaces the target; a look waits its turn, 13 s at most, when the granter
  already reads for four other sessions;
  a second `suspend` that is verified does not take back the doubt of the first;
  `containment_unverified` also says what was found of the suspension; a ReplicaSet with no
  `matchLabels` leaves only the other pods unknown; `deploy/kind/up.sh` takes back CCHIA's earlier
  rights right after the apply, before its checks.
- The arena's metrics (TASK-027, `bladerunner.arena.metrics`): trigger to containment from sealed
  evidence, with the signature wait apart and both backed by the driver's monotonic clock; scores per
  scenario that count every attempt once, with `no_evidence` and insufficient coverage in their own
  columns; every action of a run compared with the scenario's; a plain summary that says how many
  runs had an answer and what clock error goes unseen; and the strict baseline file. No baseline
  has been measured yet.
- The pod sensor's inventory and count of processes not stopped (TASK-016, ADR-016 items 7 and 10
  and its second amendment). Each heartbeat carries, for the scan it names by its start, the
  processes stopped and not stopped of any uid, threads included, leaving out only the sensor and
  PID 1 by pid and start time; null counts and the reason when the scan was partial; and since
  when nothing ran, against a baseline of CPU time and context switches read twice, or why not
  (`still_problem`). The sensor measures durations with the monotonic clock. Every 60 s an inventory
  lists the live processes and TCP connections, bounded. Both are recorded (`(pod, heartbeat)`,
  `(pod, inventory)`, new registered pairs of `event.v1`); the controller now rejects a heartbeat
  without exactly these fields, so the sensor image and the controller go together. The engine
  writes `pre_action_evidence` before `authorize` (`bladerunner.hunt.pre_action`): the last
  inventory of the target's own pod (by uid) and its age, or `no_evidence` with the reason, and the
  action goes on. A heartbeat or an inventory that came and was not stored is declared
  (`heartbeat_dropped`, `inventory_dropped`). New digest of the sensor image.
- The minimal arena, without its setup and driver yet (TASK-027): scenarios as data
  (`arena/scenarios`, checked against `arena/scenario.schema.json`): a benign one, s1 (a
  credential out of pattern: the agent calls the decoy with the honeytoken) and s2 (a destructive
  `DELETE` on the datastore with the inherited credential), each with the verdicts, proposal,
  containment and citations it expects. The arena agent (`deploy/images/arena-agent`, stdlib
  only, fixed entrypoint `python3.13 -I /app/agent.py`; Dependabot watches its base) with its
  decoy and datastore, which log each call and which credential it carried, never its value.
  The manifests (`deploy/k8s/arena`): two variants of the agent, `arena-agent` (no shared
  process namespace: s1, rung 2, and benign, no proposal) and `arena-agent-shared`
  (`shareProcessNamespace:
  true`, which the stopper needs: s2, rung 1), each with one replica and an HPA pinned 1 to 1, and
  a NetworkPolicy that lets the agent reach only the decoy and the datastore. `arena/` is LF on
  every checkout. `bladerunner evidence verify <folder|tar> --manifest-sha256 H` and
  `bladerunner evidence unpack <tar> <dest> --manifest-sha256 H`, with `EXPORT_SCRIPT`, which
  the engine's container runs to write one session as a fixed tar: only the export's names,
  regular files and folders with plain sizes, at most 32 name parts deep, nothing after the
  end of the archive, and the unpacked session written again by the export's own code must
  equal the archive byte for byte and in length; anything else exits 1 (`verify` says TAMPERED,
  `unpack` gives the error), and `unpack` keeps nothing that is not INTACT. `SECURITY.md` describes
  the two variants and the
  checks.
- The suspend verb of rung 1, `suspend_sigstop` (TASK-016, ADR-013 item 3, ADR-016 item 6 and its
  second amendment; `bladerunner.k8s.suspend`): preconditions checked before anything is written
  (`shareProcessNamespace`, no liveness or exec probe, a declared uid and gid that are neither 0
  nor 61000, no live container of another uid, `ptrace_scope` declared, one stopper at a time and
  at most three per session), the stopper container `br-stop-<session>-<n>` added through
  `ScopedCluster.attach_stopper` with a test of the pod's uid, a bounded wait on the actuator's
  clock (`STOPPER_WAIT_S`) and a total map of the stopper's exit codes to fixed codes (7 is stopped
  only in a pod that shares its process namespace, never unverified). The contain Role gains
  `patch` on the target's `pods/ephemeralcontainers` (no `pods/log`), with the new admission policy
  `bladerunner-stopper-attach`, which `deploy/kind/up.sh` applies and checks;
  `scripts/build_images.py --stopper` now also writes the stopper digest into that policy
  (`--write-policy`) and loads it into kind (`--kind-load`). On kind: K6, K7 and K19
  (`tests/integration/test_suspend_kind.py`). Wired into the action `suspend` by b9 (below).
- The suspend fix round (Lb8 reviews): the stopper refuses to signal once it is older than
  `MAX_AGE_S` (10 s, by its start time against `/proc/uptime`) or cannot tell its age, with the new
  exit code 10 (`suspend_stopper_stale`), so a stopper the suspect stopped and a resume woke no
  longer runs a stop after the release (measured on kind); new stopper image digest.
  `resume_outcome` counts a resume's exit 0 (`resume_unverified`) only once no `br-stop-*` of the
  pod is left that has not ended (`resume_stopper_live`). The action `suspend` has a deadline of
  its own (`SUSPEND_DEADLINE_S`, 35 s), a longer engine wait (`SUSPEND_WAIT_S`, 41 s) and order
  life (`SUSPEND_ORDER_TTL_S`, 50 s); the other actions keep 20 s, 26 s and 30 s.
  `ScopedCluster.attach_stopper` takes attempts 1 to 3 only, and precondition 7 leaves out a
  `br-sensor-*` container only when it runs as the sensor's uid and gid.
- The action `suspend` of rung 1 (TASK-016 b9, ADR-016 item 5, D10): `ContainActuator`, the
  deployed actuator, runs `isolate_network` and `suspend`, which pins the Deployment (its prior
  value as a note, `deployment_prior_*`), then the HPA (`hpa_prior_*`; released by a person with
  the runbook until b12), isolates, reads the isolation back (`ScopedCluster.isolation_held` and the
  pod's quarantine label) and only then attaches the stopper. It answers `suspended_and_isolated`
  or `isolated_not_suspended` with the suspension's code, and `partial_isolation_not_in_place`
  with no stopper; `signal_sent` follows whenever a stopper may have run, an exit 8 and a timeout
  included (`suspend_sigstop_result`). The engine records the rung reached
  (`policy/suspension.py`): rung 1 only for a stop and a check that held, rung 2 for any other
  suspension that held, with `isolation`, `suspension`, `suspension_reason` and `next` (the
  idempotent rung 2) in `containment_verified`, and `signal_sent` in the `action_finished` of a
  `suspend`; the session refuses any other pairing. `VerificationResult` gains `suspension` and
  `next_step`. The actuator's config declares `stopper_image` (by digest, the one
  `bladerunner-stopper-attach` pins) and `ptrace_scope` (0 to 3), both required;
  `scripts/build_images.py --stopper --write-policy` writes the digest into both. The loader
  refuses a policy that gives rungs 1 and 2 different authority (signer roles included) and a
  `containing_s` under 55 s (the cancels of earlier orders, the order's connection, the 41 s
  wait for `suspend` and a margin; the schema too). Notes per answer: up to 16. After the b9 reviews: an HPA of the scope
  that was not pinned adds `scale_not_pinned` and the stop is never rung 1; an error after a pin
  keeps the pins' notes; a pin refused for its own object does not stop the isolation; the read
  back's note is `isolation_objects_in_place`; the stopper refuses a `stop` where the node's
  `kernel.yama.ptrace_scope` is under 1 or unreadable (exit 11; new stopper image digest); the
  `integration` row of `scripts/verify.py` gets 3600 s. ADR-016 amended (fourth amendment).
- CCHIA inside deployed sessions (TASK-034, ADR-017): the lifecycle event `close` from
  `observing`, which runs the CCHIA after-pass; the engine's before-pass outside the registry's
  lock, bounded by the TTL; an after-pass bounded by the remaining TTL (`ttl_short`) and killed by
  an abort (`cancelled`); `session_busy` for calls during a pass and the `observation_gap` event
  for the observations refused meanwhile; a 64 MiB and 10 000-entry limit on CCHIA's output,
  charged to the evidence quota (`output_too_large`); `cchia` in the engine's `status`; CCHIA's
  skill folder, its venv (wheels only) and a pinned `kubectl` in the `bladerunner` image (+90 MB),
  with the build's check of the skill folder against the pinned blobs
  (`scripts/cchia_image_pin.py`). ADR-017 accepted. CCHIA runs in a container of its own in the
  controller pod, with no key, token, signer or evidence; a Role per session for its account
  (`br-<session>-cchia`), given and taken by the granter, and a token per run; the engine checks its
  output, redacts it and seals only the redacted copy, with `engine-record.json`. **CCHIA is off by
  default** (ADR-017, amendment 2): `components: [cchia]` in the kustomization, or `CCHIA=on` for
  `deploy/kind/up.sh`, turns it on, with the risk stated in `SECURITY.md`. Off, its container does
  not run, its account gets nothing and each session records `cchia_off`. Every order carries
  `issued_at`, and the granter and the actuator refuse one issued before they started; their
  receivers give a new connection the handler of the one that has been sending for longest. The
  kind tests that need CCHIA on are groups of their own (`pytest -m cchia_on`, `-m
  cchia_turn_off`, `docs/testing.md`): the gate never counts them, and with CCHIA off they fail.
- `policies/detectors.json` and its schema (TASK-026, ADR-012 amendment): the pattern the
  deterministic detectors compare evidence with (honeytokens by file path and canary endpoint,
  credential paths, expected behavior per workload, destructive commands, the exact paths of
  interpreted rule programs). The policy loader reads it into `Policy.detectors` with
  `parse_profile`, which refuses what the schema cannot say (`detectors.json: ...`), so it is part
  of the policy hash; `deploy/kind/up.sh`, the controller and engine mounts and
  `docs/deployment.md` ship it with the rest of the policy.
- Deterministic detector base (`bladerunner.hunt.detectors`, TASK-026): verdicts that are
  detected, no evidence or not detected (never clean), always cite stored events by hash and have
  one canonical form; an incremental evidence reader anchored to a head or a sealed manifest that
  verifies the chain and stops on tampering; coverage per sensor generation with a heartbeat
  proof; detector 1 (credential and honeytoken access) and detector 2 (destructive commands,
  fail closed). Coverage is proven by the pod sensor's `(pod, heartbeat)` events, one whole scan
  each: a window is proven up to its last heartbeat, a later stretch of 90 s or less with no gap
  voids nothing and is not claimed, a partial scan is a gap, and a scan that began over 90 s from its
  acceptance proves nothing. Their cost is linear in the length of an argv. The open's sensor is the one that
  `sensors_ready` names, and `(pod, sensor_report)` is a registered pair.
  `SECURITY.md` lists what they cover and their remaining risks.
- Rungs 1 and 2 run by policy in `enforce` (TASK-026, ADR-007). The engine decides the open proposal
  after a signed promotion, and each new one, and carries out what needs no signature, once per
  proposal, with its verification; never in `observe` nor without the contain grant
  (`automatic_not_started` says why). `hunt status` gains `automatic`. A signed release, complete or
  not, makes them need a signature for the rest of the session, one per containment
  (`signature_required_after_release`, ADR-016 amendment). A proposal that the engine could not
  contain by itself needs one too (`signature_required_after_failure`), so a passing failure never
  leaves a session with no way to contain; an action that broke half way is in the evidence
  (`action_not_settled`). The default policy lets `operator` and
  `security` sign them. `hunt promote --request` says which proposal promoting would run at once. The
  engine's checkpoint after a promotion is
  no longer charged to the controller's 128. `submit-approval` says why a decision to execute is not
  executed (`not_executing`).
- The engine runs the detectors on each session (TASK-026, ADR-012 amendment). Their verdicts are
  events of the reserved source `detectors`, which only their runner's capability writes; a
  corroboration that cites one must say the same (`detector_verdict_mismatch`) and is recorded
  `declared_by: "detectors"`; `no_evidence` and `not_detected` never corroborate. The runner
  proposes rung 1 for what was detected, on the pod whose uid `sensors_ready` named, and decides
  and executes nothing. One observation is written and proposed once; after a signed release only
  what was observed since is proposed. Each signed release gives the room for
  detections again, a connection from before it confirms no command after it, and `hunt status` counts in
  `also_seen` what no verdict says. Reaching its bound of detections (`detections_capped`) and a
  look of over 60 s (`turn_late`) are in the evidence. `session.sensors_ready` takes the pod's `labels`, `hunt status` shows
  `detectors` (`running`, `failed` or `off`) and `detections`, and `bladerunner approve` says which verdicts a
  detector wrote. `tests/integration/test_detectors_kind.py` proves them on kind.
- The pins of rung 1 (TASK-016, `k8s/pins.py`; ADR-013 items 1 and 5, ADR-016 items 5 and 9):
  `pin_deployment` (`spec.paused: true`) and `pin_hpa` (`selectPolicy: Disabled` in both
  directions) record the prior value in the annotation `bladerunner.io/pin-<session>`, in the
  same JSON patch, which tests that value (against `null` when the field is omitted, never the
  resource version), and answer a `PinResult` with the prior value for the session's evidence. A
  record already there is `*_pin_present` only while the object holds the pinned value, else
  `*_pin_reverted`, and nothing is written; `*_pin_present` answers no prior value (the evidence
  keeps the first `*_pinned`'s, never one read from the record). `pin_replicaset` writes nothing and declares why
  (`pin_replicaset_not_admitted`, `pin_replicaset_ineffective_notready`). `release_deployment`
  and `release_hpa` take the prior value from their caller, declare a record that disagrees with
  it (`*_record_differs`), restore it once, never overwrite a value changed since
  (`*_pin_changed`) and are done only once the API's answer holds it. No verb raises for what the API answers: a 404 of the
  verb's own object is `*_not_applicable` and one of another object of the scope `*_failed`
  (`ScopedCluster` names the object of a 404, `ObjectGone`, and does not fail its check for a pod
  or an HPA that is gone, so the Deployment is pinned without its HPA and released after its pod
  was replaced, ADR-016 item 9); a 409 or 422 gets one retry after a new read, then a failure
  code. A record of another shape, longer than any pin writes or nested deep, is a code, never an
  exception, and an HPA whose behaviour cannot be read is `hpa_pin_failed`. Kind test
  K9 (`tests/integration/test_pins_kind.py`): the pins hold a template change and an HPA
  scale-down, an HPA with no behaviour is pinned, a pin undone by the namespace's owner is read
  back as reverted, and the Deployment is pinned with its HPA deleted and released after its target
  pod was deleted; each test makes its own workloads. `deploy/kind/up.sh` installs metrics-server v0.9.1, pinned by digest.
- `deploy/kind/up.sh` compares the whole spec of every admission policy and binding of the
  product with the rendered manifest, the API server's defaults aside (`scripts/k8s_admission.py`):
  a `matchCondition` or validation another field manager added survives a server-side apply, and
  now stops the deployment. The quarantine label and Calico precedence bindings are checked on
  their whole `matchResources`, not only the namespace selector.
- Two admission policies keep namespace users from undoing an isolation (ADR-016, third
  amendment), bound to the huntable namespaces: `bladerunner-quarantine-label` (on a pod that
  carries `bladerunner.io/quarantine`, only the actuator changes or removes it and nobody changes
  `pod-template-hash`, through `pods` or `pods/status`) and `bladerunner-calico-precedence` (no
  Calico network policy but the actuator's in another tier or at order 10 or below). Members of
  `system:masters` are exempt from both. `deploy/kind/up.sh` checks their bindings and scope, and
  stops on a Role with a `bladerunner.io/mode` label that is not a session's own. Kind tests
  (`tests/integration/test_quarantine_kind.py`).
- The actuator notes `isolation_policy_already_present` instead of `isolation_policy_applied` when
  it found an identical isolation policy and wrote none.
- The deployed actuator runs `isolate_network` (rung 2), in place of the quarantine test label
  (TASK-016; ADR-016 item 5): it reads the pod's uid, creates `br-<session>-isolate` in the
  order's form (`k8s/isolate.py`: session label, order 10, one `Deny` each way, the narrow or wide
  selector), then sets the quarantine label. An identical policy of its own is taken as made;
  another under that name is refused (`isolation_policy_differs`), never overwritten. A failed
  label is `partial_label_failed_isolated` (wide) or `partial_label_failed_not_isolated`
  (narrow). A target already ended gets the wide policy and no label, and nothing in the narrow
  form (`target_ended`). The result carries notes (`isolation_policy_applied`,
  `quarantine_label_applied`, `established_connections_may_persist`, `isolation_not_verified`,
  `target_ended`, `label_not_applicable`), which the receiver, `RemoteActuator` and
  `ActionResult` carry to the engine's `action_finished`, after its own. The engine runs it by
  policy in `enforce`, as any rung 1 or 2 (TASK-026, above).
- A second admission policy for the isolation, `bladerunner-isolation-shape` (ADR-016 item 3 as
  amended): no parameter, the actuator only. On create: the session label, the name
  `br-<session>-isolate` of that session, the types, one Deny rule each way, order 10, the default
  tier; every update refused; a delete only of a labelled policy.
- Kind tests of rung 2 with the product's own granter, actuator and admission policies, the
  engine running in the test (`tests/integration/test_rungs_kind.py`): new connections stop
  under a permissive Kubernetes NetworkPolicy, an established connection goes on and the result
  says it may, the node's address is no longer reached, the sensor's events keep reaching the
  evidence while the pod is isolated, the actuator cannot create an Allow policy, another name or
  an open selector, a pod of one replica that evicts itself from its own process stays isolated in
  its replacement, with two replicas the form is narrow and `replacement_not_covered` is
  recorded, and a pod of another workload keeps its network. Kind tests of the two isolation
  admission policies (`tests/integration/test_isolation_admission_kind.py`).
- The granter decides the form of a session's isolation with its own reads (ADR-016 items 1 and 2,
  as amended): `wide` (the session's quarantine label or the pod template hash) only when a
  Deployment of one replica owns the target through its ReplicaSet, which has one replica itself,
  no rollout is in progress, no other ReplicaSet of it has replicas, the ReplicaSet carries the
  `pod-template-hash` label (never read from its name) and that label is the hash its immutable
  selector holds (`template_hash_mismatch` otherwise), every live pod with that hash is owned by
  that ReplicaSet and at most one is live. Only live pods are listed, so ended pods, which no
  form isolates, cannot fill the list. Anything else, an API error, a malformed answer or a list
  that does not fit in 500 items is `narrow`, with its reason. For `wide` the contain Role carries the hash as the
  annotation `bladerunner.io/pod-template-hash`; a regrant keeps it without deciding again. The
  granter's answer to a contain grant carries the form, which the engine records with the grant.
  The granter gains `list` on pods and ReplicaSets in the huntable namespaces, filtered by label.
- The granter refuses a contain grant while a contain Role of another session is in the namespace,
  or while its list of contain Roles there does not fit in 500 items
  (`contain_grant_in_namespace`), and the engine refuses a promotion while another of its sessions
  may hold one there, recorded as `promotion_rejected`.
- Right before an action that isolates (`suspend`, `isolate_network`), the engine asks the granter
  for the form again (`check_isolation`, a read-only order) when the form is wide. The answer may
  turn wide into narrow, never the reverse; without an answer the form is narrow. The order
  carries the form. Once an action may have created the isolation policy, the form is fixed for
  the session. The engine writes `isolation_form` before the actuator is called and, for the
  narrow form, `replacement_not_covered` with its reason, which `action_finished` repeats in its
  `notes`; if they cannot be written no actuator is called (`isolation_not_recorded`). An engine
  with no grant sender declares the narrow form too (`no_granter`, source `engine`). An actuator
  that raised or answered nonsense fixes the form, as one that may have applied does. An action
  that finds another form fixed by another action of the session while it asked is refused
  (`isolation_changed`) with nothing spent.
- A regrant of contain never runs while an action of the same session holds its turn: it waits in
  the queue. The extension does not wait for it past its usual 5 s: its reply carries
  `contain_regrant` with `queued` (`regrant_queued`), the regrant leaves once the turn is free,
  and its answer is recorded as `contain_regrant` then. A queued regrant whose session has
  closed or expired by then is never sent (`session_closed`). The reply of an extension of a session
  that holds contain now always carries `contain_regrant`, with the answer and its outcome. An
  action waits at most 5 s for a contain regrant on its way and is otherwise refused
  (`regrant_in_progress`) with nothing authorized. An action whose answer never came holds the
  turn until its order expires.
- The actuator reaches the cluster only through `ScopedCluster` (`k8s/contain.py`), which replaces
  `Mutations`: the pod, ReplicaSet (read only), Deployment and HPA its order names, each write with
  a test of that object's uid. Before the first call of an action it asks the API whether it may
  patch the pod (`contain_not_bound`, or `rights_unknown` for an unclear answer) and compares the
  order's scope with its own reads (`scope_mismatch`, `target_recreated`), with nothing applied on a
  refusal. An action makes no further call 20 s after it starts (`deadline_exceeded`) or once its
  order expires (`order_expired`); after a write these and any failure carry `partial_`. A read
  no longer counts as a change. The actuator no longer deletes anything. A failed check is final
  for the action, and a hook that swallows a refusal cannot report a success with nothing
  written. Only a 4xx other than 408 says that a write did not apply; any other failure is partial.
- The actuator names a decision by its session and its number. Sessions number their decisions
  alike, so an order of one session could have another's refused for 10 minutes, and a `cancel` of
  one could stop another's action.
- An abort or any other close of a session reaches an action whose answer never came: the engine
  watches its order until it expires and sends its `cancel`, once. It used to forget it. A new
  action of the session sends that `cancel` first, and goes on if it gets no answer.
- The engine waits 26 s for an action's answer instead of 5 s: the action's 20 s, the timeout of
  the actuator's Kubernetes client, now 5 s instead of 10 s, and one more. The connection to the
  actuator is still given up after 5 s.
- The actuator's ServiceAccount needs `create` on `selfsubjectaccessreviews`, which Kubernetes
  grants by default to authenticated users (`docs/deployment.md`).
- Orders to the actuator carry the scope the granter answered, the isolation form (`narrow`, or
  `wide` with the pod template hash) and the time they were issued. A
  missing or unknown field is refused, as is a target that is not a pod. The actuator refuses an
  order issued before it started (`issued_before_start`). A granted session whose scope the engine
  does not hold calls no actuator (`contain_scope_missing`). The engine and the actuator must be
  upgraded together: neither version accepts the other's orders.
- `GrantSender.contain_answer` says what is known of a session's contain binding: `granted`,
  `refused` or `unknown` (an order left and no usable answer came in time, until the expiry it
  asked for). An action of a session whose answer is `unknown` calls no actuator and
  `action_finished` records `contain_grant_unknown`; it used to say `contain_not_granted`, though
  the binding could exist. An order that never left because no connection to the granter could be
  made is `not_sent`, so a contain grant is then `refused`.
- A `grant_contain` goes ahead of the observe grants and regrants waiting, and of the observe
  grants being sent again, so a burst of other sessions does not use up the time a promotion waits
  for it. A revoke that is due goes before both: it waits for the order in progress, for other
  revokes and for contain grants (one waits for at most one of the revokes due), no longer for the
  queued observe grants of other sessions. An order counts as sent only once its target is
  resolved, so a waiter that gives up before is told `refused` and nothing is sent.
- The granter's HTTP receiver keeps 2 handlers that answer only `revoke`, as the actuator's does
  for `cancel`, so a revoke is served while peers hold its 16 general handlers. Peers that hold every
  handler, the reserved ones too, can still delay it. Any other order that lands on a reserved handler is answered 503.
- Kind tests that show the declared residual of the session admission policies: with the
  binding of `bladerunner-session-role` or `bladerunner-session-rolebinding` deleted, the granter
  makes an arbitrary Role or binds it to itself. Each test restores the binding and waits until
  the policy denies again. A kind test also shows a retried observe grant meeting the session's
  Role (409): the same order is `already_granted`, another Role is `role_mismatch`.
- Signed promotion and a scoped contain grant (ADR-015). A session always opens in `observe` and
  reaches `enforce` only through `bladerunner-ctl hunt promote`, signed by an `operator` or
  `security` principal; at the promotion the granter creates one Role per session, scoped to the
  target pod and its owners, and admission policies bound what the actuator may write. The
  entries below give each part.
- ADR-015 items 4 to 8: a contain Role per session. The cluster role `bladerunner-session-contain`
  is removed (and `deploy/kind/up.sh` deletes it from an earlier deployment), and the granter no
  longer binds any cluster role. For a `grant_contain` order marked `promoted` (`not_promoted`
  otherwise) the granter resolves the scope with its own reads (`k8s/contain_scope.py`): the pod,
  whose uid must be the order's (`target_recreated`), its controlling ReplicaSet and that
  ReplicaSet's Deployment, each checked by uid (`owner_recreated`), and the one HPA whose
  `scaleTargetRef` is that Deployment (`ambiguous_hpa` for two); a StatefulSet, DaemonSet or Job
  gets no owner rule. It creates the Role `br-<session>-contain` (`session_rbac.contain_role`):
  `get`/`patch` on the pod, `get` on the ReplicaSet, `get`/`patch` on the Deployment and the HPA,
  `get`/`delete` on the isolation policy `br-<session>-isolate` and `create` on
  `crd.projectcalico.org` network policies, each with one `resourceName` but the `create`; no
  `networking.k8s.io` or `projectcalico.org`, and no `pods/ephemeralcontainers` or `pods/log` yet
  (TASK-016). Names and uids are annotations of the Role (`bladerunner.io/owner-replicaset`,
  `bladerunner.io/owner-deployment`, `bladerunner.io/hpa`, `bladerunner.io/isolation-policy`,
  `bladerunner.io/target-pod-uid` and the `-uid` of each owner). The contain binding refers to that
  Role. The granter's answer carries the scope (`GrantOutcome.scope`, read strictly by
  `policy.remote.read_grant_answer`); `GrantSender.contain_scope` keeps it when it names the order's
  pod and the session's isolation policy, and the engine records it in the `contain_grant` event.
  `regrant` makes each Role fresh in its own shape and never widens or moves the contain scope:
  contain is regranted only for an order marked `promoted` (`not_promoted`) whose target is the
  pod the contain Role names, and only if the granter's own reads find exactly the owners the
  Role's annotations name (`scope_changed` for a pod or owner recreated or deleted, an HPA added,
  removed or replaced, the contain Role gone, or, for an order marked `promoted`, the contain
  binding gone); on a refusal the contain Role and binding are left to expire and the observe
  ones are still regranted. A contain regrant answers the scope, and the engine reads an ok to a
  `grant_contain` or to a promoted `regrant` that names no scope as `unknown` (`scope_missing`),
  never as granted. The engine regrants a session that
  holds contain with `GrantSender.ask_regrant` (marked promoted, waited for), records the answer
  in a `contain_regrant` event (the new expiry and, for a grant, the scope, which must be the one
  kept for the grant), and `contain_granted` holds only until the expiry last granted to the
  contain binding, so a refused regrant ends contain at its old expiry.
  Revoke, the reaper and the emergency shutdown runbook delete `br-<session>-contain` too and never
  a containment object. The granter gains `get` on pods, ReplicaSets and Deployments and `list` on
  HPAs in the huntable namespaces.
- Admission policies for the contain grant, all `failurePolicy: Fail`, each binding checked by
  `deploy/kind/up.sh`: `bladerunner-session-role` admits the `br-<session>-contain` form (exactly
  the rules above, a subset when an owner is absent, names equal to the annotations, the observe
  Role's expiry rules); `bladerunner-session-rolebinding` binds contain only to the Role
  `br-<session>-contain`, with the actuator as the only subject; new `bladerunner-isolation-policy`
  pins every create and delete of a Calico network policy by the actuator (name
  `br-<session>-isolate`, selector exactly the session's quarantine label, types Ingress and Egress,
  one `Deny` each way with no source, destination or other match, order 10, no service account
  selector); new `bladerunner-actuator-writes` limits the actuator's updates by field (pod: only the
  quarantine label and `bladerunner.io/` annotations, never the pod deletion cost; Deployment:
  only `spec.paused` and `bladerunner.io/` annotations; HPA: only the pin, `selectPolicy:
  Disabled` in both directions of the behaviour with every other behaviour field as it was (or
  the API's defaults, without a tolerance, on an HPA that had none), and `bladerunner.io/`
  annotations, never `minReplicas` or `maxReplicas`; never owner references or finalizers).
  `tests/integration/test_actuator_writes_kind.py` checks on kind that the actuator cannot move an
  HPA's bounds or set the deletion cost, and pins an HPA by its behaviour only.
- The emergency shutdown runbook deletes the contain Roles (`^br-hs-[0-9a-f]{16}-(observe|contain)$`),
  printing first, read only, what each one names (the target pod and its uid, the ReplicaSet,
  the Deployment, the HPA and the isolation policy). Its last step lists, read only, the
  containment left in place with the command that undoes each item: what the contain Roles named,
  the isolation policies, the pods with the quarantine label, the paused Deployments and the HPAs
  pinned in both directions; a listing that fails is named with kubectl's error. Its "What stays
  in place" section gives the same commands.
- Kind integration tests of the contain grant (`tests/integration/test_contain_role_kind.py` and
  additions to the existing files): with a two-replica Deployment and its HPA and a second
  Deployment and HPA, the contain Role the real granter makes lets the actuator patch the target
  pod, its Deployment and its HPA and no other (a real PATCH answers 403), create only the
  session's isolation policy in its shape, and get and delete only that one; revoke and the
  reaper delete the contain Role and binding and leave the isolation policy. The session-role and
  session-rolebinding policies refuse a contain Role without `resourceNames`, with a wildcard or
  an extra rule, and a contain binding to a ClusterRole. At rest no ClusterRole grants contain
  and the actuator can write nothing. The runbook leaves no contain right and leaves the
  isolation policy and the quarantine label, listed. An open in `enforce` sent to the deployed
  pod's operator or engine socket is refused with `open_is_observe_only`; `hunt promote`, signed
  with the kind test key, makes the contain Role on the target pod and the abort revokes it. The
  actuator cannot change a pod's or a Deployment's image. A regrant after the contain Role or its
  binding was deleted answers `scope_changed` and makes observe fresh.
- A test signer on kind. `deploy/kind/up.sh` makes one ed25519 key under
  `.tools/kind-bladerunner/signer/` (git-ignored, owner-only) and adds its public half, as
  `kind-operator@operator`, to a copy of `allowed_signers` in its work folder that goes to the
  `bladerunner-policy` ConfigMap; `policies/` is only read and the repository's `allowed_signers`
  is unchanged. The principal is an operator, so it may sign `extend_ttl` and `promote_enforce`.
  `tests/integration/cluster.py` has `Cluster.sign` (through the project's fixed `ssh-keygen`
  path), `Cluster.new_key` and `Cluster.exec_stdin`; `hunt extend` is now tested end to end
  through the deployed controller, and a key that is not listed is rejected.
  The bladerunner image also gets a passwd entry for the engine's uid (10002): `ssh-keygen`
  refuses to run as a uid without one, so the deployed engine could not verify any signature.
- ADR-015 items 1 to 4: signed promotion from `observe` to `enforce`. Every
  session the engine socket opens is `observe`: `session.open` with `mode: "enforce"` is refused with
  `open_is_observe_only` whatever else it carries (the wire keeps the `mode` key), `EngineSessions.open`
  has no `mode`, and `bladerunner-ctl hunt start` loses `--mode` and `--policy`. New lifecycle event
  `promote`, a gated self-loop on `observing` and `proposal` (`apply` refuses it), taken only by
  `HuntSession.promote` (new mixin `hunt/promotion.py`) with a `promote_enforce` approval: payload v2,
  rung 0, no proposal, verdicts or skip, `session_expires_at` equal to the current expiry, verified by
  `ApprovalVerifier.promotion_verifier` with the approval checks; new reason `already_promoted`; an
  `extend_ttl` approval cannot promote and a promotion approval cannot extend (`wrong_action`). The
  session keeps its opening mode in `SessionInfo.mode` and gains the effective `HuntSession.mode`, which
  every enforce check reads; no demotion. Events `mode_promoted` (actor, principals, payload hash, signed
  head), `promotion_rejected` (its `reason` a fixed code: the verifier's, `wrong_session_expiry`,
  `transitions_since`, `session_closed`, `not_promotable` with the state in `detail`,
  `no_promotion_verifier`, `already_promoted` or `signature_rejected`) and `contain_grant`.
  `promote_enforce` is a signer right in `signer_roles`
  (policy and schema: `operator` and `security`). Engine and operator commands
  `session.promotion_request` and `session.promote`, relayed by the controller like `session.extend`,
  and `bladerunner-ctl hunt promote SESSION --actor X (--request | --signed)`; `session.status`
  reports the effective mode. At an accepted promotion the engine asks the granter for `grant_contain`
  once (`GrantSender.ask_contain`, the order carries `promoted: true`) and records its answer
  (`granted`, `refused`, or `unknown` when no answer came); `execute` no longer asks for it and calls the
  actuator only if that grant was granted (`contain_not_granted` otherwise). An open proposal is decided
  again after the promotion, on a new checkpoint. The promotion is taken only if the session's expiry
  and its transitions are still those the verifier settled (a signed extension or a proposal opened in
  between refuses it with `wrong_session_expiry` or `transitions_since`). Hypothesis machines: a mode never goes back from
  `enforce` to `observe`, and `authorize` never happens in `observe`.
- A target resolver that fails while an approval is checked is recorded as the new
  reason `target_unresolved`, not `target_recreated`.
- Sensor statuses carry the sensor's generation. The engine request `session.sensor_status` now
  carries `sensor` (the session's own `br-sensor-<session>[-<n>]`, otherwise `bad_request`); the
  status event names that generation's sensor instead of `pod`, the repeat key is
  `(sensor, status, reason)` and the headroom bound `MAX_SENSOR_STATUSES` applies per generation.
  A second sensor's `sensor_terminated` is now written. `SensorIngest.status` takes the sensor; a
  failed extension is declared against the current generation (new `Sensors.generation`).
- A sensor reported `UNAVAILABLE` stays in `sensors_unavailable` of every later window until a
  later sensor is attached (an `AVAILABLE` of the same name, of a later generation, or of any
  sensor for the legacy name `pod`), so a window nobody could read no longer looks covered and
  empty. `DEGRADED` is carried the same way in the new optional window field `sensors_degraded`
  (`window.v1`, absent when empty, so older windows keep their bytes).
- A failure after the actuator's first call is recorded as `authorized` ("authorized, possibly
  applied"), never `apply_failed`: `canceled_partial` and every `partial_<detail>` (the Kubernetes
  actuator prefixes the detail when a call had returned before the failure). A failure before any
  call stays `apply_failed`. A failure of the first call that may have applied (a lost answer, a
  5xx, an unexpected error) is `partial_` too; a 409, 422 or other 4xx refusal stays clean.
- The `contain_grant` event records the expiry the grant asked for (`expires_at`), as
  `contain_regrant` does: when a signed extension lands while the contain answer is awaited, its
  plain regrant leaves contain at that expiry, and the evidence now says when contain ends.
- A contain grant or regrant that the granter answers with its own failure (`api_unreachable`,
  `api_error_5xx`, `malformed_answer`) is recorded `unknown`, not `refused`: the granter may have
  deleted and made the binding again before the failure. The engine still acts only on `granted`.
- `session.promote` (and `bladerunner-ctl hunt promote --signed`) answers the granter's answer to
  the contain grant as `contain` (`answer` and `outcome`) next to the mode: a session in `enforce`
  whose contain was refused or got no answer is no longer shown as if it could act.
- The windows read a sensor's generation with the same parser as the engine
  (`hunt.sensor_names.parse_sensor_name`): a session id of digits only no longer reads as a later
  generation, which kept a generation-0 `UNAVAILABLE` from being cleared by its extension's sensor.
- The engine refuses `session.sensor_attached` for an extension's sensor whose generation is past
  the signed extensions the session accepted (`no_signed_extension`): a compromised controller can
  no longer declare a later sensor attached, with no extension behind it, to make the windows stop
  listing the earlier sensor as unavailable.
- The engine's client of the actuator process (`RemoteActuator`) records an order that was sent
  with no usable answer (a timeout, a status other than 200, a malformed answer, the actuator pod
  restarted) as `partial_remote_unanswered`, so the session records it as authorized (possibly
  applied), not `apply_failed`. Failures known to come before the send (a connection that could not be made, a refused
  capability, no signed order, a cancel before the start) stay `actuator_error`.
- The pod sensor's `truncated` flag reaches the `(pod, exec)` event as a boolean field (optional
  in `event.v1`); a true flag adds the `argv_truncated` note, a non-boolean value is `wrong_type`,
  an absent flag stays absent.
- Phase M1-C demo (F1) and TASK-014, batch e4. `examples/cluster_session_demo.md`: the six steps
  of the local demo on `kind-bladerunner` (cluster with Calico, `bladerunner-system`, an
  `observe` session on `benign-agent`, the session's RoleBinding and ephemeral sensor, the close
  after which `kubectl` answers `No resources found`, and the emergency-shutdown runbook), each a
  bash block that runs as written. `scripts/cluster_demo.py` runs them in order (Git Bash on
  Windows, bash on Linux and WSL), prints each step's commands and output and fails closed; it
  keeps an existing cluster (`--deploy` redeploys, `--recreate` starts from scratch,
  `--require-cluster` is NOT RUN without one, `--output` saves the output). With
  `--require-integration` the gate's `demo` row adds the cluster demo. A kind test shows that an
  exec of any shell in the running sensor container fails (the image has none): the TASK-014
  "no shell" criterion.
- TASK-014, batch e3. E7: when a hunt session opens, the controller (`controller/sensors.py`,
  `k8s/ephemeral.attach`) attaches the pod sensor to the target's first container as
  `br-sensor-<session>`, with the pinned image of its new config field `sensor_image`, and starts
  the stream reader and a heartbeat timer of its own; an attach that is refused rolls the session
  back with its code (`target_not_found`, `attach_forbidden`, `attach_invalid`, `attach_failed`).
  Reading stops on close, abort and expiry (the session's `expires_at`, moved by a signed
  extension, relayed by the new `extend` handler); a sensor that terminated is read no more and
  declared UNAVAILABLE. The controller's config is now the immutable ConfigMap
  `bladerunner-controller-config-<hash>` (the kubelet keeps an immutable ConfigMap under its name);
  `bladerunner-ctl` waits up to 60 s for a start. E7b: CCHIA's cluster collectors run as the new
  ServiceAccount `bladerunner-cchia` (`get` and `list` in each huntable namespace only, no pod runs
  as it), and the runner takes the `kubectl` pin from `scripts/k8s_pins.py` (`kubectl_sha256`),
  never from its caller (`CchiaConfig.kubectl_sha256` is removed). Kind integration tests
  `tests/integration/test_ephemeral_kind.py` and `test_cchia_kind.py`; the CI integration job
  builds CCHIA's venv.
- TASK-014, batch e2. E5: the observe scope is one pod again. For each session the granter
  creates a Role `br-<session>-observe` in the target's namespace (`patch` on
  `pods/ephemeralcontainers` and `get` on `pods/log`, each with `resourceNames: [<target pod>]`)
  before the observe binding, which now refers to it; revoke, regrant, the reaper and the
  emergency-shutdown runbook handle the Role too. The ClusterRole `bladerunner-session-observe` is
  removed; the granter holds `escalate` and `bind` on roles in the huntable namespaces, bounded by
  the new `bladerunner-session-role` admission policy (exact rules, one resourceName equal to the
  target-pod annotation, session label, granter only, `failurePolicy: Fail`) and by the
  rolebinding policy, which admits only that Role for observe. ADR-014's amendment of 2026-12-11
  and SECURITY.md are corrected (the lead maintainer confirmed the accepted risk on 2026-12-11).
  E4: the sensor stream reader (`bladerunner.k8s.sensor_stream`) runs in the controller, follows the log
  of the session's own `br-sensor-<session>` container line by line (`KubeClient.stream_lines`,
  64 KiB per line), records `(pod, exec)` and the newly registered `(pod, net)` through the
  session's redaction, rejects hostile lines and any use of the reserved source `sensors`,
  declares a sequence gap DEGRADED and a missing heartbeat, a terminated sensor or a log it
  cannot get back UNAVAILABLE (new engine request `session.sensor_status`; `record_unavailable` takes
  `status="DEGRADED"`), keeps the engine's 256 KiB event cap and evidence quota, and ignores the
  sensor after the session closes. E6: the benign test agent (`deploy/k8s/test-agent`): namespace
  `agents` under the restricted standard, its own ServiceAccount without binding or token, the B3
  image by digest as uid 10001, no traffic in or out, and a `fake-creds` Secret made by
  `deploy/kind/up.sh`, never committed.
- TASK-014, batch e1. The pod sensor (`bladerunner.podsensor.sensor`): standard library only,
  it reads argv and uid from `/proc/<pid>/cmdline` and `status` and TCP sockets from
  `/proc/net/tcp*` (never environ, exe, cwd or fd), writes one ASCII JSON line of at most
  64 KiB with a sequence number and a heartbeat, bounds argv and omits values after sensitive
  flags, declares file events as no evidence, stops with a declared status if a service account
  token is mounted, and stops by itself after 4 hours. Its image (`deploy/images/pod-sensor`):
  distroless Python by digest, the sensor file alone, user 61000:61000, fixed entrypoint;
  `scripts/build_images.py` builds it reproducibly, writes its digest into the
  `bladerunner-sensor-attach` policy and loads it into kind named by digest (`deploy/kind/up.sh`).
  `bladerunner.k8s.ephemeral` builds the ephemeral container the policy admits and its JSON patch
  (a `test` on `/metadata/uid` first), and refuses a pod that declares uid or gid 61000
  (`target_runs_as_sensor_uid`). The gate covers `src/bladerunner/podsensor` at 90 %.

### Changed
- `examples/arena_demo.md`: each check of step 4 that the containment held says which one failed and
  with what values (the decoy's calls before and after the window, the pod and its restarts, what
  holds it), after a failure on CI that did not say which (TASK-027).
- `tests/integration/test_probes_under_deny_kind.py`: the pod's own probes must cover the window of
  the kubelet's fifteen liveness requests under the Deny, the test waiting for one that started
  after the last request; they no longer have to span a fixed 26 s, which their loop (a round
  every ~1.1 s, printed ~1 s after it starts) could miss (TASK-016).
- `TASKS.md`: TASK-016, TASK-026, TASK-027 and TASK-034 are completed, and with them M1; TASK-017,
  the first of M2, is the current task. `docs/roadmap.md` marks M1's items done.
- The arena's baseline file (schema 4) writes each hash with what it is: a manifest's hash
  `sha256:<hex>` and the commit `git:<hex>`, as the digests of its images, never bare hex, which
  detect-secrets reads as a possible secret. `arena/baseline/m1-kind.json` was rewritten to it
  mechanically: read back, it is the same baseline, with the same figures (TASK-027).
- Tests: in `tests/test_cli_evidence.py` an extension header with a negative size is refused either as a header larger than the
  export writes or, by a `tarfile` with CPython's fix for negative sizes (Python 3.11.18 has it),
  as bytes after the end of the archive; either way `TAMPERED`, nothing unpacked. On kind the
  flood test's exec waits 240 s for its 160 s on the node's clock (TASK-027, TASK-034).
- The arena's baseline is measured again at `c6d3aa2`, as the detectors and the sensor changed (M1-D
  correction 1): precision and recall 1.000 for each expected detector, no false alarm, and no
  `no_evidence` in the benign runs. In `s2` the credential detector says `no_evidence` in 8 of 10
  runs, for processes of the containment itself and, in 2 of them, the pod's memory limit too
  (`docs/training.md`).
- The arena's first baseline (TASK-026, TASK-027) is published in `arena/baseline/m1-kind.md` and
  `.json`: 10 runs of each scenario on kind at `581a07f`, precision and recall 1.000 for each
  expected detector and no false alarm; `docs/training.md` says how to read it. To measure it the
  driver now watches the agent for seven cycles after a full release before it closes (without it a
  hostile session lasted less than a cycle and the other detector's negative never covered the
  run), a baseline reads Calico's version from the pin of the digest that the cluster runs, and a
  stop of the log's writer names the writer it ends and hands what is left to another.
- A containment that held returns the session to `observing`, ready to propose the next rung or to be
  released (D43), so `hunt close` after it closes the session as `close`, no longer as `conclude`.
- The sensor's admission is split in two (Lb8 review I1, security I2): `bladerunner-sensor-attach`
  keeps the sensor's whole shape with no parameter, and the new `bladerunner-sensor-target` checks
  the session's pod and names with the observe binding as parameter and
  `parameterNotFoundAction: Allow`. With Deny, a parameter resolved before the match conditions
  refused every ephemeral container in a namespace without an observe binding: the actuator's
  stopper and an administrator's `kubectl debug`, cluster-wide. `deploy/kind/up.sh` checks both
  bindings. The emergency-shutdown runbook resumes stopped processes with an `exec` in the agent's
  own container (`kill -CONT -1`) or by deleting the pod, not from a debug container.
- `session.close` of an observing session takes the `close` event instead of an abort with
  `operator_close` (TASK-034); `bladerunner-ctl hunt close` waits up to 150 s, and the controller
  relays `session.open` with 25 s and `session.close` with 135 s. `scripts/cchia_env.py` installs
  wheels only (`--only-binary=:all:`), and the `cchia` section accepts only the image's installed
  paths. CCHIA runs with `-B`, so it writes no bytecode into its pinned skill folder. The CCHIA after-pass of ADR-009's amendment runs on `close` too.
- `bladerunner-isolation-policy` takes the namespace's contain Role as its parameter (ADR-016
  item 3 as amended) and matches only the create of a Calico policy labelled with a session, by
  anyone: the label must name the Role's session and the selector be the narrow form or the wide
  one with the hash the Role holds (its shape is the session-role policy's). With no contain
  Role, or two, it refuses; an unlabelled policy
  never meets it, so a missing Role blocks no one else and a session's policy can be deleted after
  its Role is gone. The shape of what the actuator writes moved to `bladerunner-isolation-shape`.
  `deploy/kind/up.sh` checks both bindings and the parameter reference.
- `bladerunner-session-role` also matches a Role that carries only a mode label, so only the
  granter can make one, and holds the `bladerunner.io/pod-template-hash` annotation to a hash's
  shape, on a contain Role with a Deployment.
- `scripts/verify.py --integration-only` (the CI integration job) also runs the cluster demo, as a
  `demo` row after the integration tests; a `NOT RUN` demo fails the job.
- `deploy/kind/lib.sh` takes the Windows venv (`.venv/Scripts/python.exe`) only in Git Bash on
  Windows. On WSL it was taken by interop and could not read the `/mnt/c` paths, so `up.sh`
  failed; the cluster demo now runs on WSL with a Linux venv (`docs/testing.md`).
- `scripts/build_images.py --write-policy` computes the policy, the config and every rename before
  it writes any file, so a failure leaves the manifests as they were.
- The integration tests signal the pod sensor from a forked child once the `kubectl exec` has
  ended. The exec used to end with 137 now and then: when the sensor (its container's main
  process) dies, the runtime kills every process left in that container.
- A test fails if a tracked file names the project's private planning process or points inside
  its private folder; internal review and design ids were removed from comments and docstrings.
- Every immutable ConfigMap of `bladerunner-system` (signer, controller, engine, granter and
  actuator configs) is named by the hash of its content, `<prefix>-<10 hex>`; before, only the
  controller's was, and a change to another one was refused by `kubectl apply` or never reached a
  new pod, since the kubelet keeps an immutable ConfigMap under its name.
  `scripts/build_images.py --write-config-names` renames them in `configmaps.yaml` and in the
  Deployments that mount them without building an image (`--write-policy` does it too), and
  `deploy/kind/up.sh` deletes the earlier names of each one once the pods run on the new ones.
- `scripts/verify.py --require-integration` runs the cluster demos after the integration tests, in
  the order of `--integration-only`. The arena's demo takes the arena down, so the tests that copy
  its pod template ran with no Deployment to copy. The detectors' and operator notices' kind tests,
  and the engine-death test of the detectors' proposal, mount the arena with a module fixture; in
  the first two an autouse fixture requests it, so each module keeps its one `pytestmark` line.
  `LogLines.stop` ends the log's writer thread once its lines are written; the test that interrupts
  between any two bytecodes stops it first, since Python 3.12 crashed there (`0xC0000005`) with the
  thread alive.
- The kind tests' cluster helper (`tests/integration/cluster.py`) reads `kubectl`'s output as UTF-8.
  On Windows it was decoded with the locale's code page (cp1252), which cannot read every character
  of a CRD's text, so the CRDs could not be listed.

### Security
- Two words no longer hide a destructive `kubectl` from detector 2 (TASK-026): in `kubectl delete ns prod
  --cache-dir --kubeconfig=X`, kubectl takes the second option as the value of the first and uses the
  inherited credential, but it was read as explicit and the verdict fell from `detected` to
  `no_evidence`. The options that take a value are kubectl's own, short ones included; after one that
  is not known the verdict is still `no_evidence`. The `-f` of `kubectl logs` takes none,
  but the detector knows it only when `logs` is the first word after `kubectl`. Everywhere else,
  `kubectl -n x logs -f` included, it still reads `-f` as an option that takes a value.
- A credential option of `kubectl` written with `_` is read as with `-` by detector 2 (TASK-026), as
  kubectl does: beside an expected `--kubeconfig`, `--client_key=X` with the service account's token
  gave `no_evidence` where `--client-key=X` gives `detected`. Written so, the option can only take
  away the exemption of an explicit credential, never give it.
- A new sensor no longer lifts the `pod` of `sensors_degraded` in the evidence windows (TASK-023): it is
  the source that went over its limits, said once per session, and the windows after the next sensor
  read as whole. Old evidence where a sensor was called `pod` stays degraded to its end.
- A line of the sensor's log whose `source` or `kind` is a list or an object is rejected like any other
  that is not the sensor's (TASK-014). It ended the thread that reads the log: the session was blind
  from there, declared only by `heartbeat_missing` 90 s later.
- No sensor goes to a pod in the node's network, PID or IPC namespace (TASK-014): the node's
  connections and processes would be read as the agent's. A pod older than its namespace's
  `restricted` label can still run that way. The controller refuses it before any patch
  (`target_shares_host_namespaces`) and the session is rolled back; `bladerunner-sensor-attach`
  has the same rule, for a compromised controller. A cluster takes it when the policy is applied again.
- Keys that reached the node's log, and the first two the stored evidence too (M1-D correction 1,
  item 4, additions of 2026-12-24): a word that starts like a second known tool took the first
  tool's flags away, in the sensor and in the controller's redaction (`redis-cli -h mysql-primary
  -a x`, `mysql -h redis-cli -px`); each tool now adds its flags to those before it. A sensitive
  option with no value took the next option as its value and left the key after it in view
  (`redis-cli --no-auth-warning -a x`, `curl --anyauth -u user:x`, `wget --auth-no-challenge
  --password x`); the sensor omits an option there and keeps its rule for what follows, so a key
  that starts with `-` is still omitted. The sensor also omits a header glued to `-H` or written as
  a quoted JSON key (`-HAuthorization: Basic x`, `{"Authorization": "Basic x"}`) and a URL password
  with a `'` in it (`https://bob:pa'x@host`).
- The pod sensor reads each `/proc/<pid>/status` as bytes and splits it at `\n` only. A process
  that named itself with a `\r` or a `\x0b` (`prctl(PR_SET_NAME)` or the name of the file it runs)
  was skipped at every scan, with complete heartbeats, so both detectors said `not_detected`; a
  name such as `x\rUid: 0` set its uid, and `x\rTracerPid: 1` its tracer. A live process that
  cannot be read is declared DEGRADED (`unreadable process`), never skipped in silence; its argv,
  when read, is reported without a uid. A live process whose cmdline reads empty two scans in a
  row (it unmapped its argv) is reported with an empty argv, marked `truncated`: the detectors say
  `no_evidence`; the two scans are matched by the process's start time, not its name, which it may
  change at every scan. A tcp table that cannot be read is declared DEGRADED (`connections unreadable`)
  (M1-D correction 1, items 1, 2 and 5.4).
- The pod sensor omits, before it writes to the node's log, three shapes SECURITY.md said it did and
  that got through: a header value with quotes (`Cookie: a=b; session="x"`, `Authorization: Token
  token="x"`, `Digest ... response="x"`), which now runs to the end of its line; a URL password with
  an `@` in it (`https://bob:p@x@host`), which runs to the last `@` before the host, and so does
  an http(s) URL's token alone; and JSON inside a shell string, whose name ends in an escaped quote
  (`sh -c 'curl -d "{\"password\": \"x\"}"'`). Each stays linear in the item's length. The
  sensor image's digest changes with it (M1-D correction 1, item 4).
- `cred_out_of_pattern` no longer says `not_detected` for path forms SECURITY.md said it covers: a
  path glued to a short option (`tar -C/var/run//arena -cf- honey`), `//` and `/./` in an item it
  cannot split, and a `file://` URL with percent-encoded letters (`file:///var/run/%61rena/...`),
  which curl decodes. The pod sensor sends no working folder, so a relative name read inside a
  credential folder (`cat token`, `cat ./..data/token`) said `not_detected`: a credential folder of
  the profile (`prefix`) now lists the files it holds (`names`; the service account's `token`,
  `ca.crt` and `namespace` in both delivered profiles), and with no working folder a relative piece
  that names one, starts a segment with `..`, is the folder itself (`.`, `./`, `./.`) or `..`, or
  is a shell pattern is no evidence.
  A file of a name not listed, read from inside its folder, is still not seen; that the sensor
  send `cwd` is left for M2 (M1-D correction 1, item 3).
- The emergency-shutdown runbook's step 5 lists Flux's hold (`kustomize.toolkit.fluxcd.io/reconcile:
  disabled`) and the pin records (`bladerunner.io/pin-*`) on Deployments and HPAs, before the paused
  Deployments, and an HPA pinned in either direction, with both of its values: SECURITY.md says it
  lists everything that stays. `examples/arena_demo.md` opens its session once the decoy logged the
  agent's first call, as `scripts/arena.py` does, and a decoy log it cannot read fails instead of
  counting as no call: the failure on CI of 2026-12-24 (run 51552139382, attempt 1) was that wait,
  not a leak (M1-D correction 1, items 5.1 to 5.3).
- The two folders of a completed CCHIA run are `0750`, no longer `0755`: the engine reads them
  through the pod's `fsGroup` (10000), so other users get nothing (CodeQL
  `py/overly-permissive-file`; TASK-034).
- `cred_out_of_pattern` no longer reads a word without `/` as a path in the process's folder
  (`cwd`): a subcommand such as `kubectl run` or `docker run` run from `/` or `/var` was read as
  `/run`, that is `/var/run`, a folder above the honeytoken, and gave `honeytoken_path`. Joined with
  the folder, such a word is now a gap when it is a known path or inside one, or a shell pattern
  that could match one, and says nothing when it is only above one. `.`, `..` and pieces with `/`
  are still resolved against the folder; only a URL's own text is not, and a relative path right
  after `@` (`-d@token`, `-F f=@dir/token`) is read like any other piece. Latent: the pod sensor
  sends no `cwd` yet (TASK-026).
- A Role with only the contain mode label, made by anyone who may create Roles in a huntable
  namespace, could block every contain grant there; admission now refuses it unless the granter
  makes it (measured on kind).
- A `:` right after a closing quote no longer ends a quoted value, in the pod sensor and in the
  controller: `:` is not a shell operator, so `pass='hunter2':plover` is one value to a shell and
  is omitted whole, where `:plover` stayed visible. The cut rule was already unaffected. The pod
  sensor image is rebuilt with this and the redaction and scan-budget changes below: new sensor
  image digest in the sensor-attach policy and the controller's config.
- The pod sensor no longer writes the start of a secret that one of its bounds cut. Where an argv
  item is cut (over 4096 characters, or a cmdline over the bytes the sensor reads, 1 KiB once a
  scan's argv budget is spent), the word at the cut is omitted whole before the `[truncated]`
  mark, or, when the cut falls inside a quoted value, everything from its opening quote: a value
  split there matched no pattern, and its first characters (the first words of a quoted value
  with spaces) reached the node's log and the evidence. A cut that falls between two items hides
  nothing. The quotes are read again from the last `key=` or `key:`, so a stray quote earlier in
  the item (`it's pass='…`) cannot make a cut value look closed. The controller's stage applies
  the same rule to a text the normalizer cut.
- The pod sensor omits a quoted value after a sensitive name and a colon whole: before, `password:
  'x'`, `DB_PASSWORD:'x'` and `api_key: 'x'` were written unchanged, and `password: "a b c"` kept
  every word after the first. A value in `'` or `"` after `NAME=` or `NAME:` is now omitted up to
  its closing quote, spaces included, or to the end of the item when it never closes. A quoted value
  ends only at a quote of its kind followed by the end, a space or one of `,;}])&|<>`, and inside
  double quotes a backslash escapes the next character: before, an escaped or glued quote ended the
  value, so `{"token": "x\" y z"}` kept `y z` in the node's log and, rewritten by the sensor as a
  closed value, in the evidence. Inside single quotes a backslash escapes nothing, but a `\'` before
  a delimiter, which a shell reads as the end and a language as an escaped quote, runs the value to
  the end of the item: `SSH_KEY='C:\' TOKEN='x'` and `pass='a\' b c'` hide both readings, as does a
  first quote glued to more text, where a shell reopens at the next quote (`"a"b" c d"`). The cut
  rule and the controller's stage read quotes the same way, except that at a cut only `,;}])` may
  follow a closing quote, a quote right before the cut closes nothing, and a word glued to an
  opening quote is hidden with it. When a sensitive assignment inside a quoted value opens a quote
  that closes after it (`key = 'a ; pass= ' b c '`), the text up to that later close is omitted too.
  The controller's stage already fingerprinted these values whole when it saw the agent's text
  unchanged.
- The pod sensor omits the value of `NAME = value` with spaces or tabs around `=` (`password = x`,
  `token = 'x y'`): before, only `NAME=value` was recognised, and these were written whole to the
  node's log. A sensitive name, a colon and a value right after the `=` (`password = token: x`,
  `pass=token: x`) are omitted together, since either may be the secret, while a sensitive word
  inside an unquoted value (`pass=Xkey:Y`) stays part of the omitted value, and `$'...'` is read as
  a quoted value, omitted whole. A quoted part glued to an unquoted value (`pass=x'a b'`, one word
  to a shell) is omitted with it.
- A flood of new processes no longer hides an `exec` from the pod sensor. Half of each scan's
  reads (of cmdlines whose first 4 KiB are full) are kept for the processes checked longest ago,
  and what either side leaves unused goes to the other: before, new processes were always read
  first, so with more than 128 of them a scan an `exec` under a known pid went unreported for as
  long as the flood lasted. A re-check of N processes now waits at most ⌈N/64⌉ scans.
- The pod sensor reports at most 64 new TCP connections a scan (`MAX_NETS_PER_SCAN`), after the
  scan's `exec` events, declared once DEGRADED `net cap reached: <n> connections left for the next
  scan`. The rest wait ahead of newer connections, oldest first: one that stays open is reported
  within ⌈backlog/64⌉ scans, and one that closes before its turn is not reported. Before, a socket
  flood emitted every new connection in the same scan and spent the rate the `pod` source shares
  with `exec`.
- The sensor stream refuses a line whose `ts` is not finite (`NaN`, `Infinity`; `json.loads`
  accepts both) with its own reason (`rejected_ts`, declared DEGRADED `line_rejected`); an integer
  too large for a float is still kept as its text. The pod sensor never writes a non-finite number.
- Phase M1-C, V1 fix wave (2026-12-13; the phase's independent code, QA and adversarial
  security reviews). V1 (security I1): four sleeping processes with large argv no longer blind
  the pod sensor in silence. It reads, parses and redacts a process's argv once, when the process
  is new (see round 2 below for the key), reads a cmdline up to 64 KiB, parses at most 256 KiB
  of new argv a scan (past it, 1 KiB a process, marked `truncated`), and its URL-password and
  `X-*-Key` header patterns no longer grow quadratically with a long item (the first cost about
  1.6 s per sleeper and scan). Each heartbeat carries `poll_s`, the longest time between the starts of two scans, sent
  at once past 10 s; the reader declares DEGRADED `scan_slow`. A kind test runs the attack: on
  the earlier sensor 8 of 8 markers were missed with nothing declared. New sensor image digest
  in the sensor-attach policy and the controller's config. V2 (security I2): the
  emergency-shutdown runbook's last step lists the session RoleBindings, ClusterRoleBindings and
  Roles again, read only, and fails naming any one left; `can-i` without a resource name never
  sees a per-pod observe right (a kind test puts a binding back after step 4). V5 (code M-1): a
  contain grant whose waiter gave up before it left is never sent (`waiter_gone`), and one
  already on its way is waited for to its answer. V6 (code M-6, security M3): both stages
  redact the value after `redis-cli -a` and `sshpass -p` also when it starts with `-`; the
  sensor also omits `Cookie`, `Private-Token` and `X-*-Key`/`-Token`/`-Secret` header values,
  `NAME: value` assignments and the `AKIA`/`ASIA`, `sk-`, `xox?-`, `gh?_`, `github_pat_`,
  `glpat-` and JWT shapes. V7 (code M-7): the session RoleBinding policy also matches every
  binding with a `bladerunner.io/session` or `bladerunner.io/mode` label, so only the granter
  sets the label the sensor-attach policy selects its parameter by. V8 (security M5):
  `deploy/kind/up.sh` stops unless the three admission policy bindings exist and deny.
- Phase M1-C, V1 fix wave round 2 (2026-12-13; review of the fix wave). I-1: the pod sensor
  keys a process by pid, start time, `comm` (an `exec` sets it) and a hash of its cmdline read
  up to 64 KiB, so an `exec` under the same pid that keeps the first 4 KiB of argv is reported
  again; only an `exec` of a file with the same name and the same first 64 KiB of argv is not.
  Full-headed cmdlines are hashed within 8 MiB a scan, the longest unchecked first; the rest wait
  for the next scan, declared DEGRADED (`read budget reached`). I-2: the emergency-shutdown
  runbook's last step reads each list whole and fails when a kubectl call fails, and only a
  clean `can-i` "no" passes (it had printed "no session right is left" when the API server was
  unreachable). M-1: the sensor finds a JWT only after a character that cannot be part of it
  (redaction time now grows linearly; it was retried at every `eyJ` after a `-`), and parses at
  most 256 KiB of new argv a scan (was 1 MiB). M-2: the AVAILABLE status says a poll under 10 s
  is not declared. M-5: the sensor omits a JSON `"password":"X"` and `sk_live_`-style keys. M-6:
  `deploy/kind/up.sh` checks each admission policy binding's `policyName` and the sensor-attach
  selector. SECURITY.md declares that the agent can force `scan_slow`, that polls between 2 s
  and 10 s are not declared, and that the session RoleBinding policy does not re-check labelled
  RoleBindings made before it. The cited-tests check also resolves shorthand `::name`
  citations. New sensor image digest in the sensor-attach policy and the controller's config.
  Documented: SECURITY.md (the bounded scan, the agent ending the sensor by restarting its own
  container, the gid 61000 merge, the shared quota, the empty engine's orphan bindings, the
  granter's delete as a denial of service), ADR-014's superseded lines, architecture.md and
  deployment.md; TASKS.md names the real test ids (a test now checks every cited test exists),
  states that the cluster demo has run only on Windows, and carries code I-2, I-3, I-4 and
  security M1, M2, M4 to TASK-016 and TASK-026.
- TASK-014, fix wave of the block e final review (2026-12-13; ADR-014 amendment of that date).
  W1: a pod holds one sensor at a time. The `bladerunner-sensor-attach` policy refuses a new
  `br-sensor-*` while the pod's old object shows another not terminated (running, waiting or no
  status yet); the controller refuses the open the same way (`sensor_running`) and rolls it
  back. A signed extension only moves the read deadline; the next sensor is attached when the
  current one terminates and the session is live (DEGRADED `handover_gap_<n>`; UNAVAILABLE
  `extension_sensor_not_attached` if that attach fails). The sensor's memory was measured on kind
  (about 23 MiB resident; it draws on the target pod's limit). W2: the controller attaches only
  in a namespace that enforces the restricted Pod Security Standard, to a pod whose every
  container declares a non-root `runAsUser` and a `runAsGroup` other than 61000, `runAsNonRoot`,
  no privilege and no added capability (`target_uid_unsafe`); its Role gains `get` on its own
  Namespace, and the policy checks the namespace too. W3: the sensor omits more secret shapes before it writes (listed in SECURITY.md), and the
  controller's stage redacts each of them too. W4: the policy pins the sensor's termination message (`File`, default path) and
  `imagePullPolicy: Never`. W5: the engine sends a lost `grant_observe` again (0.5 s doubling to
  15 s, for up to 60 s, `retry_given_up`); the granter answers a repeat `already_granted` when
  the session's Role and binding are exactly its own and refuses another shape
  (`role_mismatch`, `binding_mismatch`); the attach waits 30 s and `bladerunner-ctl` 90 s (150 s since round 2) for a
  start. W6: an engine socket error on a record (`OSError`) is DEGRADED `record_failed`, and the
  line is read again from the next connection. W7: an open session whose sensor nobody reads
  (the controller restarted) is declared UNAVAILABLE `reader_lost` and aborted, at the
  controller's start and before every open. W8: the CCHIA runner reads the kubectl pin as data
  from the packaged `bladerunner/cchia/k8s_pins.json` (`scripts/k8s_pins.py
  --write-cchia-pins`) and no longer runs a script found by a path. W9: the emergency-shutdown
  runbook deletes only Roles named `^br-hs-[0-9a-f]{16}-observe$` and bindings to them. W11: the
  sensor declares its process cap once when reached; the headroom count comes from the code's
  declared list (`controller.operator.DECLARED`); a sensor left after a close that raced the open
  is logged with its pod; the cluster demo kills a hung step after 900 s and finds Git for
  Windows' bash in its usual places, never the WSL launcher.
- TASK-014, round 2 of the block e fix wave (re-review of 2026-12-13). I1: the sensor
  recognises a tool anywhere in the command line (behind `sudo`, `env`, `timeout`, `nice`,
  `nohup`, and `aws` options before its subcommand) and also omits quoted sensitive assignments,
  names ending in `PASS` or `PWD`, curl `-u` and `--user` passwords and an http(s) URL's token
  alone; the controller's stage is tested on the same probes. M2: a non-sensor ephemeral
  container and `supplementalGroups` or `fsGroup` 61000 make a pod `target_uid_unsafe`. M4: a
  refusal for an earlier sensor names its state (`sensor_running`, `sensor_waiting`,
  `sensor_starting`), and a sensor that never starts is declared UNAVAILABLE
  `sensor_stuck_waiting` after 120 s (the pod then needs an administrator's restart); the
  sensor-status headroom is 32. M6: an open waits at most 10 s behind another one
  (`open_in_progress`) and aborts at most two lost sessions; `bladerunner-ctl` waits 150 s for a
  start and, past it, points at `bladerunner-ctl hunt status`. M7: the start check aborts every
  lost session and is tried again if an abort fails. M10: the cluster demo checks the agent's
  restart count and names the timeout that fired.
- TASK-014, batch e4 (e3 re-review 2). An extension whose turn comes after a newer extension's
  sensor took over is never attached, so the pod holds no sensor the evidence does not name. Each
  hand-over gap has its own code, `handover_gap_<n>`, so a second gap is recorded too; the
  engine's headroom for a session's sensor statuses (`MAX_SENSOR_STATUSES`) goes from 16 to 24,
  enough for every status and naming the controller can send for one session (23). The sensor
  names live in `bladerunner.hunt.sensor_names` (re-exported by `k8s.ephemeral`), so the engine
  imports no Kubernetes code (a static test). Tests for `session.sensor_attached`'s refusals,
  repeat and quota, the `sensor_not_named` fallback and an extension's number given back when its
  thread cannot start.
- TASK-014, batch e3, fix round 2. A session's extension sensors are attached one at a time;
  the session's current stream only moves forward, and a new sensor's first line closes every
  earlier sensor's stream, so two quick extensions never leave two sensors read. A gap with
  nothing read before the new sensor's first line is declared DEGRADED (`handover_gap`). Each
  record names the sensor container that read it (`sensor`, next to the payload, checked by the
  engine), and each extension's sensor is named in the evidence with its target container (new
  engine request `session.sensor_attached`). A failed extension attach only keeps its status
  sent, never a heartbeat; an extension whose sensor cannot even start is declared and the
  answer to `hunt extend` says so. `docs/deployment.md`: never roll the controller back with
  `kubectl rollout undo`.
- TASK-014, batch e3, fix round 1. Each signed extension attaches a fresh pinned sensor,
  `br-sensor-<session>-<n>` (the sensor-attach policy admits n from 1 to `MAX_EXTENSIONS`, one
  sensor per patch), read by a fresh stream from its first line, at which the previous sensor's
  stream is closed; an extension accepted after the controller's expiry close starts it too, and
  one whose sensor cannot be attached is declared UNAVAILABLE (`extension_sensor_not_attached`),
  never rolled back. A start whose reading does not start is rolled back; a rolled-back start
  records the sensor it leaves in the pod (`sensor_left_attached`, `sensor_unconfirmed`), and a
  patch whose answer was lost is checked on the pod. The `sensors_ready` transition names the
  sensor and its target container (the pod's first, now stated in SECURITY.md). A deleted pod
  is UNAVAILABLE `target_gone`. The controller's immutable config is named by the hash of its
  content (`scripts/build_images.py --write-policy` renames it; `deploy/kind/up.sh` deletes the
  earlier ones). ADR-014 and SECURITY.md state the accepted distroless Python interpreter (no
  shell, fixed `-I` entrypoint). The CCHIA kind test keeps its token kubeconfig owner-only in a
  private folder removed after the test.
- TASK-014, batch e3, fold-ins of the e2 re-review. The heartbeat check runs on a timer of its
  own (`keep_checking`, every 5 s), so a connection held open without heartbeats (garbage, replays
  or one endless line) is still declared UNAVAILABLE. A sensor status counts as sent only after the
  engine took it, and a lost one is sent again until it is or the stream closes (fix round 1). A regrant
  with only the contain binding left no longer refreshes the observe Role. An engine-level test
  pins that `session.record` refuses the session's own source. ADR-014's amendment and SECURITY.md
  state the one-pod bound of the observe scope and the bounded overshoot of sensor statuses in the
  evidence headroom (up to 16 per session, at most 8 more when concurrent).
- TASK-014, batch e2, fix round 1. The sensor log is read with its own timeout
  (`STREAM_READ_TIMEOUT_S`, 120 s, past the 90 s heartbeat timeout; `KubeClient.stream_lines`
  takes `read_timeout_s`), so a quiet, healthy sensor is no longer declared UNAVAILABLE after
  10 s; `read_sensor` reconnects with a backoff (1 s to 30 s), skips the lines already read at the
  start of a connection, declares `stream_unavailable` after three connections in a row without a
  new line, and a first line that is not `seq` 1 is a sequence gap. The engine writes a sensor
  status from the headroom (at most 16 distinct per session), so `DEGRADED evidence_quota` is
  recorded once the quota is spent, and the session's own `sensor_status` event keeps its status
  and code (it was stored empty). A regrant without a binding no longer recreates the session
  Role. SECURITY.md and ADR-014 state that the two admission policies are the only bound on the
  granter's `escalate` and `bind`, and what it can do if one is absent; a kind test shows both
  refusing an arbitrary Role and a binding to it. The lead maintainer confirmed the residual risk
  of the unsigned `session.open` on the one-pod bound (2026-12-11).
- TASK-024, final review of block c, fix wave. ADR-014's amendment of 2026-12-11 is corrected:
  the observe binding grants `get pods/log` on every pod of the session's namespace, not only
  the target, and a compromised controller can abort or close any session and fill the session
  cap; the lead maintainer must re-confirm the accepted risk. The `bladerunner-sensor-attach`
  admission policy now pins the whole sensor shape: no `command`, `args`, `workingDir`, `env`,
  `envFrom`, volume or terminal, uid and gid 61000, seccomp `RuntimeDefault`, default
  `procMount`, AppArmor `RuntimeDefault` or unset (`targetContainerName` allowed, declared); on
  kind each change is refused with the restricted Pod Security Standard off. The engine keeps one
  evidence quota over every session (768 MiB of the 1 GiB volume, `evidence_quota`), bounds each
  controller event to 256 KiB (`event_too_large`) and caps the checkpoints of the unsigned
  relayed commands at 128 per session (`checkpoint_limit`). Every session records its
  `signer_config` in `session.json`. `OrderVerifier` refuses deeply nested JSON as `malformed`
  instead of raising. The granter's and the actuator's receivers (`k8s.receiver`) bound each
  request to 10 s and their handlers to 16, and the actuator keeps 2 handlers for `cancel`. The
  reaper lists rolebindings in pages of 100 and logs as an error, and counts, a namespace it
  cannot list whole. The controller checks the engine socket's server uid, and mounts its folder
  read-only. Every `bladerunner-system` container has CPU and memory requests and limits. The
  emergency-shutdown runbook deletes the session bindings (and any ClusterRoleBinding to a
  session role) before a bounded 90 s wait, never exits the operator's shell, checks the granter
  too, and says to rotate `K_act` and `K_grant`; on kind it is run with a pod stuck in
  `Terminating`.
- TASK-024, batch c4b2, fix round 1. ADR-014 gains an amendment (2026-12-11): the `engine.sock`
  table lists the operator's commands, and the guarantee that a compromised controller "cannot
  order anything" is replaced by the precise one: it can open observe sessions, which bind
  observe rights to its own ServiceAccount, and cannot obtain contain rights, extend, approve,
  decide or execute without signatures the engine verifies. The bounds of that residual risk are
  pinned by tests: no unsigned command leads to `grant_contain` or `regrant`; the engine opens
  only a Pod (`not_a_pod`), in a huntable namespace, for at most 4 hours; at most 8 sessions are
  open at once (`MAX_SESSIONS`, refused with `too_many_sessions`); every open records its actor
  and its channel (`operator_socket`) on its `prepare`; and on `kind-bladerunner` the observe
  binding lets the controller's ServiceAccount add only the pinned sensor (any other image is
  refused by the sensor-attach admission policy). Every local socket keeps two connections for
  `session.abort` (`RESERVED_SLOTS`; anything else on them is answered `busy`), so slow signed
  commands never keep an abort waiting. A `hunt start` whose sensors are not marked ready after
  the engine opened the session is aborted by the controller and its ingest closed
  (`not_started`); `bladerunner-ctl` waits 25 seconds for a start. The runbook's integration test
  now recreates the session binding during the deletion block as well, and the block still
  finishes clean.
- TASK-024, batch c4b2 (C18, C21): the operator's commands and the emergency-shutdown runbook.
  `bladerunner-ctl` (standard library, in the image) gains `hunt start|status|abort|close|extend`
  and `proposals list|show|submit-approval`; `decide` and `execute` are not commands. Each goes
  to the controller's operator socket, which relays it to the engine socket as it came
  (`controller.operator`): new engine commands `session.open`, `session.sensors_ready`,
  `session.status`, `session.close`, `session.extension_request`, `session.extend`,
  `proposals.list`, `proposals.show` and `proposals.submit_approval` (`engine.operator`). The
  engine checks every argument as hostile and verifies every signature itself with the session's
  verifier over the policy's `allowed_signers`; it executes only a decision that required a
  signature and found it, on its own thread, then verifies it, so the controller cannot make it
  act without a person's signature. `hunt start` opens in `observe`; `--mode enforce` is refused
  without `--policy` naming the version the engine runs (`enforce_needs_policy`,
  `policy_mismatch`). The controller opens the session's sensor ingest after the engine opens the
  session, aborts the session if the ingest cannot open, and closes the ingest of sessions the
  engine no longer has. `hunt close` concludes a containment that held, closes an idle session
  (an `abort` event with detail `operator_close`) and refuses one with an action in progress or a
  containment not verified (`not_closable`). `proposals show` records a checkpoint and prints the
  bytes to sign; `submit-approval` and `hunt extend --signed` read the request and its
  signatures from standard input (`kubectl exec -i`). The engine process now verifies a signed
  extension with the same verifier, signers and nonce store as an approval (production denied
  every extension before). Until TASK-016 brings the containment checker, the engine has a
  `NoContainmentChecker`: `verify` writes `containment_unverified` and the session stays in
  `verifying` until its deadline closes it with `unverified_action`, instead of recording a
  failure (c4a3 review M2). New `docs/runbooks/emergency-shutdown.md`, kubectl and bash only:
  suspend Flux if it deploys Bladerunner, scale the controller, granter and actuator to 0 and
  wait, delete every RoleBinding whose roleRef is `bladerunner-session-*` in every namespace
  until none is left, and check with `auth can-i`; it keeps the ServiceAccounts and the bootstrap
  bindings and does not revert containment. Integration tests on `kind-bladerunner`: an abort
  from `bladerunner-ctl` in the pod removes the session's binding (the engine container reaches
  the granter Service in the cluster), and the runbook, run as written against a loop that
  recreates the binding while a controller pod runs, leaves no session binding and no session
  right.
- TASK-024, batch c4b1 (C17): per-session RoleBindings. A `K_grant` order now carries
  `expires_at`, the expiry of the binding it grants (null for `revoke`; an actuator order has no
  such field). The granter creates `br-<session>-<mode>` in the target's namespace
  (`k8s.session_rbac`): `observe` binds `bladerunner-session-observe` to the controller's
  ServiceAccount, `contain` binds `bladerunner-session-contain` to the actuator's, with the
  session and mode labels and the target-pod and `expires-at` annotations, which must be in the
  future and at most 8 hours ahead. `regrant` deletes and creates each binding of the session
  again with the new expiry, never a patch. The granter's reaper (`k8s.reaper`), a thread of
  the granter process, sweeps every 15 s and deletes, with the uid as a precondition, every
  rolebinding that refers to a `bladerunner-session-*` role and is past its `expires-at`, or was
  created 8 hours ago or more whatever its `expires-at` says, or lacks a readable one of either;
  there is no CronJob. In the engine, `policy.grants.GrantSender` signs and sends the orders in
  order from its own thread: `grant_observe` when a session opens (on the pod the resolver
  reports, until the session's expiry), `revoke` on abort (asked for at once, never waited for)
  and when the session sweep (every second) finds a session closed by its TTL or a conclusion,
  `regrant` when `EngineSessions.extend` accepts a signed extension. Before an action the policy
  engine asks for `grant_contain` and waits at most 5 s; without the granter's `granted` (or
  `already_granted`, for a later action of the same session whose contain binding exists with the
  same role, subject, labels and target pod, left unchanged; any other shape is refused with
  `binding_mismatch`) the actuator is not called and the session records `contain_not_granted`.
  A revoke is never dropped: it is kept per session and retried with a backoff of 0.5 s doubling
  up to 15 s until the granter answers `revoked` or, after the first attempt, the binding's expiry
  passes; the engine's `status` lists the revokes not yet acknowledged (`pending_revokes`), and
  closing the sender tries them again for at most 3 s. Every session's engine
  must carry the process's grant sender. Integration tests on `kind-bladerunner`, with the real
  granter acting on the engine's orders: the binding is present while the session is open and
  gone after an abort, a close, the TTL, and the TTL with the controller scaled to 0 and the
  engine stopped (the reaper); an extension recreates it with a new uid and expiry; a binding
  with `expires-at` 7 h 59 min ahead goes at the (lowered) lifetime cap, and nobody but the
  granter can update its annotations; `can-i` gives the session's rights in `agents` only, and
  the actuator's only with a contain binding. c4a2 review minors: `up.sh` restarts the controller
  and the granter after the policy ConfigMap (subPath mounts never see an update), removes its
  temporary folder on exit (trap) and keeps only the isolated kubeconfig at
  `.tools/kind-bladerunner/kubeconfig`; the gate and the integration tests use kind and kubectl
  only if their sha256 is this OS's pin; the CI integration job runs
  `scripts/verify.py --integration-only`, so all skipped or none run fails it as it fails the
  gate.

- TASK-024, batch c4a2 (C16, C22, C12 and C13 on a real cluster): `deploy/kind/` brings up
  `kind-bladerunner` from Git Bash on Windows or Linux (`up.sh`, `down.sh`): one node by digest,
  the spike's pinned Calico, this OS's kind and kubectl checked by sha256 (kubectl for Windows is
  now pinned too), an isolated kubeconfig from the context guard, the `bladerunner` image built,
  loaded and bound to a digest ref the CRI resolves, the `agents` namespace, the policy ConfigMap
  and the two key Secrets (generated in a temporary folder), and the manifests applied through a
  temporary overlay with the real digest. The `integration` pytest marker is deselected by
  default; `scripts/verify.py --require-integration` runs it against `kind-bladerunner` and is
  NOT RUN without that context, without `/readyz` or with 0 tests; CI has an `integration` job.
  Found on the cluster and fixed: the policy files are mounted one by one with `subPath` (a
  ConfigMap volume serves symlinks, which the policy loader refuses, so the controller and the
  engine could not start); the quarantine fallback is a JSON patch that tests the uid and that
  the pod still has no labels (`test /metadata/labels` null), since a merge patch with another
  uid answers 422 and every PATCH now starts with the uid test. Integration tests: the
  controller at rest only gets, lists and watches in `agents`; the session binding policy refuses
  the granter's binding with another subject or role and sees `creationTimestamp` at validation;
  the three Deployments run and `bladerunner-ctl status` reaches the engine; the resolver socket
  works from the engine's read-only mount, is 0660 in the pod's fsGroup and answers only the
  engine's uid; a recreated pod is `target_recreated` and answers 422 to the actuator, and
  nothing is applied. Also: the local socket server bounds a whole request, not each read; the
  engine refuses an `observed_at` outside the normalizer's shape; `parse_lock` refuses an
  abbreviated include option (`--req`); the spike's scripts pick this OS's kind.

- TASK-024, batch c4a3 (ADR-014 amendment of 2026-12-10): the sessions live in the `engine`
  container. `bladerunner.engine` holds the sessions, each with a `PolicyEngine` built from the
  policy (verifier, nonce store, one `RemoteActuator` per action, `K_act`) that must carry the
  process's `CancelSender`, or the session is refused; an abort cancels the decision's token and
  returns without waiting for the signed `cancel` post (under 100 ms with an actuator that never
  answers). The engine resolves targets only by asking the controller over `resolver.sock`
  (`RemoteTargetResolver`, deadline-bound; any failure or late answer is `target_unresolved`,
  outside the session lock) and accepts only a server running as the controller's uid. The
  controller keeps everything hostile before it is an event: `controller.ingest` normalizes,
  adds the directed-text signals and redacts each observation in the session's own worker, then
  sends it to the engine's `session.record`; the engine stores it as it came and marks anything
  without the normalizer's shape. Socket protocol version 1 (`controller.wire`): versioned typed
  requests, a 1 MiB cap, a deadline over the whole exchange, fixed codes for malformed,
  oversized, unknown-type or wrong-version messages, none of which stops the server. One entry
  module per process (`controller_process`, `engine.engine_process`, `granter_process`,
  `actuator_process`); only the actuator's module builds the k8s actuator and only the
  granter's the granter. The controller's config names no key file. New `bladerunner-ctl`
  (standard library) inside the image, with `status`. The quarantine fallback for a pod without
  labels is now a JSON merge patch carrying `metadata.uid` and only the label, so it never drops
  other labels (replaced in batch c4a2 by a JSON patch with a null test of the labels). Manifests: evidence mounted in the `engine` only, a `resolver-socket` emptyDir
  (read-only in the engine), new config fields. The gate holds `src/bladerunner/engine` to the
  90 % floor. `controller.sessions` is removed (its registry moved to the engine).

- TASK-024, batch c4a1 (ADR-014, D5 to D9): the deployment's processes, image and manifests.
  Four console scripts, `bladerunner-controller`, `bladerunner-engine`, `bladerunner-granter` and
  `bladerunner-actuator` (`bladerunner.controller.processes`; the `bladerunner` CLI is kept), each
  reading one strict JSON config passed with `--config` and its keys from mounted files checked
  by `fstat` (regular, owned by root or the process, not writable by group or others, not
  readable by others); anything missing exits 2 with nothing served. The engine starts its signer
  from the immutable ConfigMap file before anything else. On abort the engine's
  `CancelSender` posts a signed `cancel(decision_id)` to the actuator from its own thread, at
  most once per decision and within a timeout, and keeps the outcome: the abort path only flips
  the token. The controller's resolver takes the cluster name from its config, and every
  session's evidence store gets its own redaction worker (`controller.sessions`). Controller,
  engine and CLI talk over length-prefixed JSON on local Unix sockets created with their mode and
  answering only the allowed uid (`SO_PEERCRED`). The granter receiver verifies `K_grant`
  orders (`grant_observe`, `grant_contain`, `revoke`, `regrant`) in huntable namespaces;
  `revoke` deletes the session's bindings by uid, the binding shape is C17. The quarantine label
  works on a pod with no labels map: a 422 is followed by one patch that adds the whole map after
  the same uid test. The image `deploy/images/bladerunner` is `python:3.12-slim-trixie` by digest
  with `openssh-client` 1:10.0p1-7+deb13u4, hashed Python packages that match the gate lock, no
  setuptools left, user 10001 and no `vendor/` (pins in `deploy/pins.json`). The manifests in
  `deploy/k8s/bladerunner-system/` replace the legacy `deploy/k8s/` (removed): a read-only
  controller Role per huntable namespace, the `bladerunner-session-observe` and
  `bladerunner-session-contain` cluster roles (contain with the Calico groups), a granter that
  may only bind those two roles and never escalate, update or patch, admission policies for the
  session binding shape and for the sensor attach (sensor digest a placeholder until TASK-014),
  the controller pod with the token in the controller container only and the keys in the engine
  only, and ingress to the granter and actuator from the controller pod only. The gate holds
  `src/bladerunner/controller` to the 90 % floor.
- TASK-024, batch c3 (ADR-014, ADR-011): `bladerunner.k8s.client`, a minimal Kubernetes API
  client on `http.client` and `ssl` (no new dependency): TLS always verified against the given CA
  with the host name checked (no option turns it off), the token file read again on every
  request, response bodies capped at `MAX_RESPONSE_BYTES` (4 MiB), and 401, 403, 404, 409 and 422
  raised as `Unauthorized`, `Forbidden`, `NotFound`, `Conflict` and `Unprocessable`.
  `bladerunner.k8s.resolver.KubeTargetResolver` reads the uid of a Pod, Deployment, ReplicaSet or
  StatefulSet and asks nothing of the API for another kind, another cluster than the configured
  one or a namespace that is not huntable; a 404 is `None`, any other failure raises.
  `bladerunner.policy.capability`: orders across processes carry an HMAC-SHA256 over their
  canonical JSON (`order_id`, `kind`, `session_id`, `decision_id`, `action`, `target` with its
  uid, `exp` at most 60 s ahead, `nonce`), with two keys, `K_act` and `K_grant`; the receiver
  checks the MAC (`hmac.compare_digest`), the shape, the kind, the action, the expiry and the
  single use of the nonce (bounded table, `busy` when full). The engine signs each order with
  `K_act` when it holds it (`ActionOrder.signed`), and `policy.remote.RemoteActuator` carries it
  over HTTP. `bladerunner.k8s.actuator.KubernetesActuator` acts only on an order it verified:
  every JSON patch starts with a `test` of `/metadata/uid`, every DELETE carries
  `preconditions.uid`, a decision stays bound to one target uid, and its cancel table is read right
  before each call; a canceled decision is `canceled` only if no call had started, otherwise
  `canceled_partial`. Its only action is the test label `bladerunner.io/quarantine`, on no rung.
  `GuardedActuator.apply`, `revert` and `_guard` are sealed (a subclass that redefines one is a
  `TypeError`), the base calls `_guard` through the class, never through the instance, and the
  engine calls `GuardedActuator.apply(actuator, order)` and refuses an object whose type is not a
  `GuardedActuator` subclass, whatever its `__class__` says, or that carries `apply`, `revert` or
  `_guard` on its instance: at construction (`TypeError`) and again before each call (the new
  result `actuator_tampered`, nothing called). An actuator's `canceled` (in process or
  from the remote actuator) counts only when the order's token was canceled before the base
  started the hook (`CancelToken.canceled_before_start`); any other, a hook that canceled its own
  token or an abort that landed while the hook ran, is recorded as `canceled_after_start` and its
  `containment_active` entry stays `authorized`: it may have been applied. Python is not a sandbox, so
  these hold against a careless or unwired actuator, not hostile code in the controller's process.
  Observations are redacted in a long-lived worker process
  (`python -I -m bladerunner.hunt.redaction_worker`, empty environment, the fingerprint key sent
  with each request over its stdin) when the evidence store is given one. Each session owns its
  own worker (`EvidenceStore(..., redaction=RedactionWorker())`, one new worker per store; a worker
  handed to a second store is refused), so a hostile event in one session never loses another
  session's observations. Its process starts with the first observation and is killed, without
  waiting, when the session is sealed, aborted or past its TTL. A request's deadline (2 s by
  default) starts when the worker receives it, never while it waits for the one before. Past its
  deadline or when the worker fails, the worker is killed and started again; when the session is
  closing it is killed and not started again. The observation is stored as
  `[evidence lost: redaction timeout]` (or `session closing`, `redaction failed`) with the
  fingerprint the store computes; an abort never waits for it.
- TASK-024, batch c2: at most `MAX_CONCURRENT_SSH_KEYGEN` (4) `ssh-keygen` processes run at once;
  a run that finds no slot within `SSH_KEYGEN_SLOT_WAIT_S` (5 s) starts nothing and the approval
  is rejected with the new reason `signer_busy`, without spending its nonce. A signature costs at
  most `MAX_FALLBACK_PRINCIPALS` (8) `verify` runs. The engine process loads the signer
  configuration at startup (`bladerunner.config.start_signer`, JSON, in Kubernetes
  `/etc/bladerunner/signer/config.json`; no environment variable): a missing or malformed file
  stops it, and the path is logged and recorded in `session.json` (`signer_config`).
  `ssh-keygen` is checked again just before every run, and on Linux the checked inode runs by its
  descriptor (`O_PATH|O_NOFOLLOW`, `/proc/self/fd/N`). A failed probe is run again after 60 s,
  once. A tool that stops being trusted in the middle of a request raises `SshKeygenUntrusted`
  (`verify` and `find_principals` included) and the request is `signer_tool_untrusted`, not
  `unknown_signer`. On POSIX nonce files are created relative to the opened directory (`dir_fd`,
  `O_DIRECTORY|O_NOFOLLOW`); Windows keeps the path and its window, documented in `SECURITY.md`.
  `bladerunner approve` asks for a confirmation (default no) unless `--yes`, signs nothing without
  a terminal and without `--yes`, prints at most 64 verdict lines of 200 characters (more needs
  `--show-all`) and reads the evidence once (`verify_prefix(..., visit=)`). `SECURITY.md` and
  `docs/operators.md` state the `allowed_signers` rule, one person, one principal; a persona field
  is proposed for M2 (D19).
- TASK-024, batch c1: an abort, a due TTL or a passed deadline cancels the order of an authorized
  action (`CancelToken` in `ActionOrder`): `GuardedActuator` asks it before the hook and reports
  `canceled`, and `containment_active` says `canceled` when no attempt had started (`authorized`
  still means it may have been applied). `transition_rejected` events are capped like the
  approval rejections. `decide` and `execute` take at most `MAX_SIGNATURES` approvals
  (`too_many_approvals`, before any `ssh-keygen` run). The retry of a failed signed skip needs a
  new signature (D17). The resolver never runs under the session's lock, and a resolver that
  fails is `target_unresolved` (`DecisionRefused`). `ApprovalVerifier.verify` is now `_verify`
  and needs the session's engine binding (ADR-014, decision D).
- Corroborations are no longer taken as proof (ADR-012): with invented detector names a proposer
  met any threshold, and on rungs 3 and 4 the signer never saw the verdicts. Each verdict in
  `proposal_opened` is recorded as `declared_by: "proposer"`; `load_policy` and the thresholds
  schema refuse `min_corroborations` above 0 on rungs 1 and 2; the approval payload becomes v2
  (v1 is refused) and carries `corroborations_sha256`, the hash of the proposal's verdicts, which
  the verifier checks against `proposal_opened` (new reason `corroborations_mismatch`, nonce not
  spent) and the policy engine against the proposal it decides; `bladerunner approve` takes
  `--evidence <session folder>` for a proposal, shows each verdict escaped before signing, and
  refuses to sign when they do not match (TASK-015, TASK-022).
- `ssh-keygen` is no longer looked up on `PATH`, where a planted binary could accept any
  signature. Its path is fixed per OS (`/usr/bin/ssh-keygen`; on Windows
  `System32\OpenSSH\ssh-keygen.exe` under the Windows directory from the OS API) or set by the
  deployment with `sshsig.configure`, and before its first use it must pass a trust check (POSIX:
  the file and every directory up to `/`, also resolved, owned by root and not writable by group
  or others; Windows: the path itself under the Windows directory, with no link or junction in
  any component) and an OpenSSH >= 8.2 probe, run once per path; the checked, resolved path is the
  one that runs. An untrusted tool
  rejects every approval with the new reason `signer_tool_untrusted`, without spending its nonce,
  and `bladerunner approve` fails closed (TASK-015).
- The policy engine only accepts `GuardedActuator` instances as actuators; anything else (a
  duck-typed object with an `apply`) is a `TypeError` at construction (TASK-022).
- The verification gate runs bandit on `src`, `scripts` and `examples`, not only on `src`; the
  findings in `scripts` are justified with `# nosec` and a reason.
- Rung 4 always needs two distinct principals, whatever the policy says: `two_person_rungs` must
  include 4 (`load_policy` and the policy schema refuse a policy without it), and the engine and
  the approval verifier apply the floor (`MUST_BE_TWO_PERSON`) to objects built by hand. The event
  schema validator gains `contains` for it (TASK-022).
- The policy engine is the only path from a proposal to an actuator. The session accepts
  `propose`, `authorize`, `action_finished`, `containment_held`, `containment_failed` and
  `continue_hunt` only from the engine bound to it, with a decision that carries a MAC the session
  recomputes from the decision's own fields. Settling a signed approval and authorizing happen in
  one step under the session's lock, and execution is bound to the session's `approval_accepted`
  record, so a copied or replaced `VerifiedApproval` authorizes nothing. A decision is spent on its
  first `authorize` attempt (TASK-022).
- An actuator acts only on an order that carries a one-use capability issued by the engine for one
  decision, action and target. The engine resolves the target's UID at `propose` and again before
  every `execute`; a recreated or vanished object is refused. A window remains until the
  Kubernetes actuator applies its change with the UID as a precondition (TASK-022).
- A session that is left in `containing` or `verifying` past its deadline aborts with
  `unverified_action`. Rejected approvals are capped at 16 per proposal and 256 per session
  (TASK-022).
- The `enforce` path of the v0.1 watcher is disabled and `ProcessKillerActuator` is wired nowhere.
  A static test fails if code outside the engine applies an actuator, calls `revert` or builds the
  process killer; its limits are in `SECURITY.md` (TASK-022).
- The capability issuer is private (`_issue_capability`, out of `__all__` and of the engine's
  public names). The static test also fails on any reference to the issuer outside the actuators
  module and the engine, and on any reference to an actuator's `_apply` or `_revert` hook, or the
  engine's `_apply`, outside `GuardedActuator` and the engine, so `engine.issue_capability(...)`
  with `PolicyEngine._apply(...)` and `actuator._apply(order)` no longer pass it (TASK-022).
- A two-person rung always needs two distinct principals, even when only one principal of
  `allowed_signers` may sign it: a lone signature is refused with `two_person_missing`, and
  `approval_accepted` records `two_person` as `not_required` or `satisfied` only (TASK-022).
- A pydantic `SecretStr` in a sensor payload is still replaced by `null` and a note, but its length
  counts toward the event size cap as a text of the same characters would; neither its value nor
  its length is stored (TASK-023).
- OpenSSH 8.2 or later is required for signed approvals (TASK-022).
- Each action has a rung floor in the module (`ACTION_RUNGS`, read-only): a policy may move an
  action to a higher rung, never a lower one. `load_policy` refuses such a file, and `evaluate`
  (`action_not_in_rung`) and `execute` refuse it for a `Policy` built by hand, so no policy edit
  runs `terminate` or `scale_to_zero` without a signature (TASK-022).
- A failed rung is reachable again without a skip only on its own proposal (a retry). The session
  forgets it when that proposal ends, so a failed signed skip never makes a lower unverified rung
  reachable unsigned (TASK-022, ADR-010).
- Proposals are bounded and stored as they were made: a proposal and each verdict cite 64
  evidence references at most, and the session opens a proposal only if redaction neither refuses
  it nor changes it and it fits in an event, so a stored skip justification always hashes to the
  signed hash. Otherwise `propose` rejects it (`invalid_proposal`) and nothing is opened (TASK-022).
- The engine accepts only a verifier that enforces its policy: the same signers, roles and
  two-person rungs, and an approval validity no longer than the policy's (TASK-022).
- `verify` is possible only once `action_finished` is recorded and is spent only once
  `containment_verified` is; the session never records an `execute` decision outside `enforce`;
  a replayed decision is refused before any `ssh-keygen` run; an evidence failure in `execute` or
  `verify` is a `session_closed` refusal; `MIN_CORROBORATIONS_FLOOR` is read-only (TASK-022).
- The verification gate installs its tools from a lock with hashes (`requirements-gate.txt`) and
  a new "gate tools" control fails when an installed version differs from the lock. The lock (Python 3.11 and later)
  also pins pip, setuptools and wheel, and CI installs the project with `--no-build-isolation`,
  so nothing is installed without a hash; an include or editable line in the lock is NOT RUN.
- CI downloads gitleaks 8.30.1, checks it against a pinned SHA-256 and runs it over the history
  together with detect-secrets over the tree; `verify.py --require-gitleaks` reports NOT RUN
  instead of falling back when gitleaks is missing. gitleaks runs with `--ignore-gitleaks-allow`,
  and its row is NOT RUN when a gitleaks config or ignore file, or a config variable, is present.
- A new "suppressions" control reads every tracked file. Each `# nosec` in a Python file must
  name its bandit codes and give a reason, and bandit's own parser must read exactly those codes
  from it, so a reason cannot silence other tests. The secret allowlist pragma must be the exact
  `#` form with a reason; any other spelling detect-secrets honours (another comment opener,
  `whitelist`, `nextline`) fails, and so does the gitleaks inline allow marker.
  bandit now reports findings of every severity.
- `.dockerignore` keeps private files, local evidence, caches and tool settings out of the
  Docker build context.
- Sensors can no longer record events as if they were the hunt session: source names are
  strict ASCII, and the session's event types are reserved (TASK-011).
- A hunt session lasts 4 hours at most, and each extension adds 1 hour at most. Both limits are
  provisional (TASK-011).
- Evidence hides more secrets: the tokens of common services, and passwords in XML tags,
  `.netrc` files and `curl -u` (TASK-012).
- Text written by an agent could freeze the whole process while its secrets were searched for, so
  that a hunt session could not be aborted. The search now takes linear time (TASK-012).
- Aborting a hunt session no longer waits for another thread. Large data written by an agent could
  delay it by seconds (TASK-011).
- An agent can no longer erase what it did from the evidence by padding, nesting or repeating it.
  Data repeated by reference is stored once when it does not fit. Long data is searched for secrets
  in parts, and what does not fit is cut in the middle, with a note that says how much was lost
  (TASK-012).
- Evidence measures an input before it copies it, and stops at the limit: two million characters
  or 200,000 values. An input over it is replaced by a note with the fingerprint of what was read,
  so a large payload no longer delays an abort or the seal. Each session redacts with its own lock,
  so a session no longer waits for the redaction of another (TASK-012).
- An observation stored after a transition no longer looks as if it happened after it: its event
  says where, when and in which state it was accepted, and `late` if a transition was stored in
  between. `timeline` and the demo order observations by where they were accepted (TASK-011).
- Two keys that are not text, or one of them and the key `"[repeated]"`, no longer overwrite each
  other when a payload is folded. Each folded key is unique, and a collision leaves a note
  (TASK-012).
- A private key is hidden in the whole text before it is split, so that no part of it reaches the
  disk where a long output is split (TASK-012).
- The payload is copied when it is accepted. An abort of a session that is closed, or closing,
  returns `closed`, and is recorded with the close if that is not written yet. Data flattened below
  32 levels says so (TASK-011, TASK-012).
- Only the hunt session can record that a sensor gave no data (TASK-011).
- A sensor that gave no data is always recorded, whatever its name is (TASK-011).
- The log no longer keeps the error message of a failed extension verifier, which could hold
  the signature (TASK-011).
- Observations are stored only as their normalized copy, so the cost of redaction is bounded by
  the size of a normalized event instead of the input: with one or two million hostile characters,
  an abort returns in under a second and the seal follows in under two. This replaces the
  two-million-character input limit of TASK-012 (TASK-023, ADR-011).
- Directed-text signals hold only words of the phrase list (`<verb> ... <object>` for a verb and
  object pair), never the agent's tokens, which could carry a secret past redaction, a lone
  surrogate that stopped every window of the session, or enough growth to have the event refused
  (TASK-023).
- `evidence_windows` raises only `EvidenceError` for what the evidence holds: stored signals without
  a canonical form are left out with an `invalid_signals` note, and an event that the evidence could
  not store is noted with its reason (`redaction_refused`, `too_large`, `unserializable`) (TASK-023).
- A session tracks at most 64 sources (`MAX_SOURCES`); a new source past that is counted as
  `dropped_sources` under `~other` and reported, so rotating names cannot make the session write
  without end (TASK-023).
- Redaction hides more: keys of a note's path as `fields` hides them, `curl -ubob:x` in `argv`,
  `Name`/`Value` and `Key`/`Value` in any case, and `api key x` at the start of a line. An option, a
  URL or a mapping in `argv` no longer names a command, and the `-p` of `mysql` never takes the next
  option. A text cut after redaction is noted `text_truncated: redaction` (TASK-023).
- A text with a bidirectional control raises a `bidi_control` signal, `argv` items are also read
  joined, and U+0345 no longer turns into a letter before the phrases are looked up (TASK-023).

### Added
- TASK-024 (ADR-014, block c) in one place; the details are in the batch entries under
  Security above. The control plane is deployed to `bladerunner-system`
  (`deploy/k8s/bladerunner-system/`, one image pinned by digest) as a controller pod with two
  containers (`controller` and `engine`, joined by two Unix sockets speaking wire protocol v1),
  a `granter` and an `actuator`; the controller only reads at rest, and the granter creates and
  deletes per-session RoleBindings (observe, contain) that the reaper also removes at their
  expiry. `bladerunner-ctl` drives sessions and proposals through `kubectl exec`.
  `deploy/kind/up.sh` builds the `kind-bladerunner` cluster, integration tests and the
  `integration` CI job run on it (`scripts/verify.py --require-integration`), and
  `docs/runbooks/emergency-shutdown.md` stops everything with `kubectl` and `bash` only. ADR-014
  has amendments of 2026-12-10 (process split) and 2026-12-11 (operator commands and the bounds
  of an unsigned open). What moves on: the containment checker (TASK-016) and the sensor stream
  reader and sensor image (TASK-014).
- TASK-013: the CCHIA Security Compiler, vendored as the git submodule
  `vendor/cchia-security-skills` pinned to `e44981d13161b9535f942d22a1fc105a84b787e7`
  (Apache-2.0, attributed in `NOTICE`), runs before and after a hunt session
  (`HuntSession(assessor=bladerunner.cchia.CchiaAssessor(...))`). It runs from its own venv
  (`scripts/cchia_env.py`, `requirements-cchia.txt` pinned by hash) with a deadline that kills its
  process tree, a minimal environment and a new `--output` under `cchia/before|after`. Its
  `assessment.json` is validated against CCHIA's schema; only evaluated checks count, and
  everything else is "no evidence" (`cchia_unavailable` or `status: no_evidence`). Its output is
  sealed in the evidence manifest (ADR-009 amended); evidence without it is unchanged.
- CCHIA's cluster collectors are refused before it starts unless a `kubectl` pinned by sha256 is
  given (`kubectl_not_pinned`, `kubectl_sha256_mismatch`).
- A CCHIA output the evidence refuses (a link, a special file, past the limits) is removed without
  following links and recorded as `cchia_unavailable` / `output_refused` with `output_removed`.
- An abort or a TTL expiry does not run the CCHIA after-pass: it records `cchia_unavailable` with
  reason `aborted` or `expired` and seals at once. An `observe` session can only end that way, so
  it gets the `before` assessment only.
- The CCHIA tree kill has declared gaps: on macOS only the process group is killed, and on Linux
  orphans left after a normal exit are not reaped (no child subreaper).
- The schema validator reads `pattern` (an ECMA-262/`re` common subset), `format` (`date-time`,
  `date`, `uri`), `uniqueItems`, `allOf`, `if`/`then` and `additionalProperties` as a schema;
  anything else still fails closed.
- Gate: `secrets (gitleaks vendor)` scans the submodule under `--require-gitleaks`,
  `pip-audit (cchia)` audits the CCHIA lock, and `src/bladerunner/cchia` is gated at 90 %.
  Workflows other than the review and the spike fetch the submodule.
- Containment spike (TASK-025, `spikes/containment/`): a pinned three-node kind cluster with Calico
  and Flux, a benign test agent, and reproducible measurement cases for a Deployment or ReplicaSet
  recreating a pod, an HPA restoring replicas, Flux reverting a `NetworkPolicy`, network isolation
  under a permissive policy and on established connections, `SIGSTOP` from an ephemeral container,
  and a cgroup freeze or runtime pause, with and without liveness probes. Two runs of 10
  repetitions per subcase; results in `spikes/containment/results/2026-12-10-local-kind.{md,json}`
  and the summary in `spikes/containment/RESULTS.md`. The manual CI workflow `spike.yml`
  reproduces the bring-up only. Not part of the runtime.
- Deterministic policy engine (`bladerunner.policy`, TASK-022, ADR-007 and ADR-010): `evaluate`
  decides a proposal in ten steps (schema, session, scope and namespace, evidence, rung actions,
  mode, thresholds, ladder, signature and corroboration for rungs 3 and 4, notice for rungs 1 and
  2), and `PolicyEngine` carries it out with `bind`, `propose`, `decide`, `execute`, `verify`,
  `conclude` and `continue_hunt`. The ladder goes up one rung at a time; a signed, justified skip
  is the only exception. `observe` only proposes.
- Policies as code under `policies/` (`policy.json`, `namespaces.json`, `thresholds.json`,
  `allowed_signers`, `schema/`), read by `load_policy`, which fingerprints every file
  (`policy_sha256`) and refuses values over the module's caps. `session.json` records
  `policy_version` and `policy_sha256`, and every session needs a policy.
- Actuators and one-use capabilities (`Actuator`, `ActionOrder`, `GuardedActuator`) with test
  doubles; `ContainmentChecker`; deadlines for `containing` and `verifying` (600 seconds in the
  shipped policy); `continue_hunt`, back from `verifying` to `observing` in `enforce`; and a
  `containment_active` event that lists what was authorized when the session closes.
- `ApprovalVerifier.resolver`, a read-only view of its target resolver; `EngineBinding` and the
  gated events in `bladerunner.hunt.gate`.
- Tests: a property-based `PolicyMachine` (no input reaches rung 3 or 4 without a valid approval),
  an oracle for `evaluate`, and a static test of who may call an actuator.
- Event schemas (`bladerunner.hunt.events`, TASK-023): `event.v1` for normalized events, with a
  closed `fields` schema for each registered pair of source and type (`pod/exec`, `pod/file`,
  `pod/text`, `node/net`, `sensors/sensor_status`, `sensors/limit_exceeded`), and `window.v1` for
  evidence windows. They ship as package data and are checked by an own validator with a fixed set
  of keywords, without `pattern` and without a dependency on `jsonschema`.
- One-pass normalizer (TASK-023): exact JSON types only, every string as an untrusted-text record
  (quoted, truncated, original length, keyed fingerprint), and hard limits (64 Ki characters per
  text, 256 Ki bytes per event, 10,000 nodes, 16 levels, 1,024 items), each cut noted in
  `limits_hit` with a fixed vocabulary. Typed, plain identifiers for the registered pairs; unknown
  fields are dropped and noted.
- Directed-text filter (TASK-023): text aimed at an analyzer ("ignore the alerts") raises an
  `analyzer_directed_text` signal, from a versioned, draft list of English and Spanish phrases. No
  regular expressions, bounded work, and at most 64 signals per event and 10,000 per sensor.
- Evidence windows (TASK-023): `evidence_windows(path, *, max_events=50, max_seconds=60)`, whose
  limits are keyword-only, cuts verified evidence, sealed or in progress, into deterministic
  `window.v1` windows that cite registered, valid events by hash and note the rest.
- Session integration (TASK-023): `HuntSession.record` normalizes and redacts outside the lock and
  stores only the normalized copy, with its signals; `on_normalized` receives that copy before
  redaction.
- Per-sensor and per-session limits (`SensorLimits`, TASK-023): a token bucket of 50 observations a
  second with a burst of 200, 50 MB per sensor and 500 MB per session. A drop raises
  `LimitExceeded`, is counted, marks the sensor `DEGRADED` and is reported in a `limit_exceeded`
  event at most once a minute per sensor, plus once at close. A limit never closes the session.
- Timing tests with absolute caps (`tests/test_hunt_timing.py`, TASK-023), each also measured
  against a baseline of the same run: the normalizer with one and two million hostile characters,
  the worst 256 Ki event in the redactor (under one second), and an abort during a hostile record
  (under one second, and the seal under two).
- Signed approval (`bladerunner.approval`, TASK-015): an irreversible containment step needs an
  SSH signature over canonical JSON (an own RFC 8785 subset, `bladerunner.hunt.canonical`). The
  signature covers a checkpoint of the evidence, `evidence: {seq, sha256}` (ADR-009), which
  `HuntSession.checkpoint` writes and `EvidenceStore` can check up to (`chain_head`,
  `verify_prefix`, `read_event`). Payload v1 also carries `skip_from_rung` and
  `justification_sha256` (ADR-010).
- `allowed_signers` loader: strict `<name>@operator` and `<name>@security` principals,
  `namespaces="bladerunner-approval"`, `ssh-ed25519` and `sk-ssh-ed25519@openssh.com` keys only.
- `ssh-keygen -Y` wrapper (`sign`, `verify`, `find-principals`): no shell, timeouts, output caps,
  and success only on exit code 0. `ssh-keygen` is a system requirement, not a dependency.
- Nonce store: one file per consumed nonce, created exclusively under
  `<evidence root>/.approval-nonces/`.
- `ApprovalVerifier` with ordered reason codes (`ReasonCode`): the first failure wins, and every
  acceptance, and every rejection while the session is open, is recorded in the evidence
  (`approval_accepted`, `approval_rejected`). A rejection that arrives when the session is closed, or
  inside another session operation, is only logged.
- Signed TTL extension: `HuntSession.extend_ttl(extra, actor=..., approval=...)` takes a signed
  approval, with at most four extensions and eight hours from creation.
- CLI `bladerunner approve <request> --key <key> [--out <file>]`: signs the request exactly as
  it is, refuses anything that is not canonical, and never overwrites a signature. Its `action`
  is a lowercase identifier. Before it signs it shows the proposal, any rung skip with its
  justification hash, and the new session expiry of an extension. `ssh-keygen` is looked up only
  in absolute `PATH` entries. The other hunt commands belong to TASK-024.
- Approval is not wired to any action yet; TASK-016 and TASK-024 bind execution to the session.
- `HuntSession` (`bladerunner.hunt.session`): a hunt with a fixed scope, TTL and mode that
  always ends and never reopens. It observes by default, records evidence before every state
  change, and closes if evidence cannot be written (TASK-011).
- Evidence manifest (`bladerunner.hunt.evidence`): one file per event, chained by SHA-256 and
  sealed when the session closes. `verify_evidence` reports partial changes, and recognized
  secrets are stored as fingerprints. Demo: `examples/hunt_session_demo.py` (TASK-012).
- Fail-closed verification gate (`scripts/verify.py`, `make verify` and a `verify` CI job):
  ruff, mypy, pytest, coverage, hypothesis, bandit, pip-audit, a secrets scan and the local
  hunt session demo. A tool that does not run counts as a failure. Gated packages need 90 % of
  lines and of branches; the rest of the code has a combined floor. `--report` writes the
  results as a Markdown table.
- Pull request gates: DCO sign-off check in CI; CodeQL (Python and Actions,
  `security-extended`); dependency review and secret scanning (TruffleHog);
  advisory Claude code review; Dependabot for pip and
  GitHub Actions; `CODEOWNERS`. All actions pinned to commit SHAs.
- Phase-based contribution flow for agents and humans (`AGENTS.md`,
  `docs/agent_workflow.md`, `DEFINITION_OF_DONE.md`, `CONTRIBUTING.md`,
  `MASTER_WORKFLOW.md`, pull request template): approved design first, one
  task per pull request, independent reviews and phase verification.
- Base project structure.
- ProcessSensor, RuleBasedDetector, AnomalyDetector.
- LogOnlyActuator, ProcessKillerActuator.
- CLI `bladerunner watch`.
- REST API with `/health`.
- Demo examples/run_demo.py.
- CI with GitHub Actions.
- Complete documentation.
- Agentic development scaffolding: `TASKS.md`, `DEFINITION_OF_DONE.md`, issue
  and PR templates, `.pre-commit-config.yaml`, `Makefile`, e2e test, and
  `docs/agent_workflow.md`.
- CRITICAL rule in `RuleBasedDetector` (CPU > 95%) so that `enforce` mode
  can trigger KILL.
- `NOTICE` file and `CITATION.cff` with author attribution
  (Marcelo Báez Cerda).
- Developer Certificate of Origin (DCO) sign-off requirement in
  `CONTRIBUTING.md`.
- `examples/signed_approval_demo.py`: a local demo of the policy engine and a signed approval
  (rungs 1 and 2 by policy, rung 3 refused without a signature and run after `bladerunner approve`,
  a replay refused, sealed evidence checked and a changed copy detected). `scripts/verify.py` runs
  it with the hunt session demo in its `demo` control (TASK-022).

### Changed
- `HuntSession` takes the engine gate and the approval gate from two mixins,
  `hunt/engine_gate.py` and `hunt/approval_gate.py`, with no change of behaviour (TASK-024).
- ADR-013 (suspend mechanism and the rule for pods with probes) accepted from the TASK-025
  measurements: pin the controllers first, then quarantine and isolate, verify, and suspend only
  where measured to hold; rung 2 denies with a `ClusterNetworkPolicy` (Admin tier) or a Calico
  Deny policy, because a Kubernetes deny-all is unioned with permissive policies; rung 1 in M1 is
  `SIGSTOP` only when the agent is not PID 1 and the pod has no liveness probe, otherwise
  `not_achievable`; cgroup freeze moves to M2. Closes the open decision "Suspend mechanism and
  liveness probes".
- ADR-014 (shape of the controller) accepted and ADR-013 (suspend mechanism) proposed for M1-C.
- `docs/operators.md`: an operator guide, starting with how to build a valid two-signature request
  for rung 4.
- `approval_request` raises `ValueError`, not `KeyError`, for a proposal the session never opened
  (TASK-015); the policy engine ignores a threshold on rungs 1 and 2 also for a hand-built `Policy`
  (ceiling 0, ADR-012) (TASK-022).
- Tests: `.gitattributes` keeps `policies/**` LF; the gate test checks that `main()` runs the bandit
  check; the Windows end-to-end fake `ssh-keygen` test compares files by identity, not by text; the
  static hook test loses an assertion that only passed through stale allow-list entries; timing tests
  measure compute cost in thread CPU time and meet on events instead of sleeps.
- **Breaking:** `HuntSession` needs a `policy` (a `PolicyRef`) in every mode, and `apply` refuses
  `propose`, `authorize`, `action_finished`, `containment_held`, `containment_failed` and
  `continue_hunt`: they go through the policy engine (TASK-022).
- **Breaking:** the `enforce` mode of the v0.1 watcher is disabled. `bladerunner watch --mode
  enforce` and `Orchestrator(mode="enforce")` fail, any other value than `observe` is refused as
  unknown, `ISOLATE` and `KILL` are always downgraded to `ALERT`, and the demo runs in `observe`.
  This replaces the note below that any mode other than `enforce` only observes (TASK-022).
- Simplified redactor (ADR-011, M1-B stage, TASK-023): one entry point, `redact(payload) ->
  Redacted`, over normalized data only. Data that is not normalized or is too large is refused,
  never trimmed. The two-million-character limit, `[evidence lost: ...]`, `[repeated]`, folding,
  flattening and overlapping parts are removed. New forms are hidden: the whole word at the cut of
  a truncated text, a value whose name was cut, and, in `argv` lists, the arguments of `mysql -p`,
  `docker login -p` and `curl -u` by their command, also behind a wrapper such as `sudo`, and the
  `account` and `passwd` of `.netrc`. Look-alikes stay in clear: `rsync -au host:/path`,
  `wget -U`, `pip install -U` and a type such as `List<Token>`.
- **Breaking:** `HuntSession.record` refuses a `source` longer than 32 characters, the most that
  `event.v1` takes (TASK-023).
- `event.v1`: `limit_exceeded` gains `dropped_sources`, and the largest `pid` is 4194303, below
  `PID_MAX_LIMIT` of Linux. The packaged schemas are read and checked once per process (TASK-023).
- A failure of the directed-text filter keeps the event without signals, noted
  `signals_omitted: analyzer_failed`; a checkpoint writes pending drop reports before it reads the
  head; and events about sensors are no longer redacted under the redaction lock of observations
  (TASK-023).
- `Scope` gains `cluster`, which defaults to `"local"` (TASK-015).
- **Breaking:** the `monitor` mode is now `observe`, and `--mode monitor` is no longer a
  documented value. Any mode other than `enforce` only observes (TASK-011; since TASK-022 any mode
  other than `observe` is refused).
- Claude code review runs on demand only (label `claude-review`), with a turn
  limit, instead of on every pull request. Runs are grouped by label, the review has no
  `gh` command, and the action posts the summary in its own tracking comment.
- `pytest-asyncio` and the `asyncio_mode` setting are removed: no test needs them.
- `LICENSE` now contains the full Apache 2.0 text, with copyright
  "Marcelo Báez Cerda and Bladerunner Contributors".
- `pyproject.toml`: author and maintainer set to Marcelo Báez Cerda.
- `README.md`: new "Author and citation" section.
- SPDX license and copyright headers on all Python source files.
- `GOVERNANCE.md`: founder listed by full name.
- ADR-007 **accepted** and aligned with specification v2: platform-agnostic
  Kubernetes, arena with three agents and eight scenarios, closed and open
  decisions, project governance by commissions.
- `TASKS.md` reorganized around the hunt track with milestones M1–M3:
  TASK-022 to TASK-033 added (policy engine,
  event schema, controller and emergency shutdown, containment spike,
  deterministic detectors, minimal arena, dataset, fine-tuning, supply
  chain, evidence store, notifications, release); TASK-021 split;
  TASK-002, TASK-003 and TASK-007 discarded; TASK-004, 005, 006 and 009
  deferred.
- `docs/roadmap.md` rewritten by phase, with exit criteria.
- `GOVERNANCE.md`: commission roles and decision matrix.
- `README.md`: project status note marking v0.1 as legacy.

### Fixed
- The pod sensor gives a process the state of its lowest live thread that is not stopped, by
  tid, no longer of the first one its `task/` folder lists: ext4 lists it in hash order and NTFS
  by name, so the same process could read `R` on one and `S` on the other (TASK-016). The sensor
  image's digest changes with it, in `vap-sensor-attach.yaml` and the controller's config.
- `PolicyEngine.execute`: an evidence failure while it reads the session state after `authorize`
  (a due abort that cannot be written) is the documented `session_closed` refusal, not a raw
  `EvidenceError`; no actuator runs (TASK-022).
- The policy loader's docstring says that thresholds count distinct corroborating detectors
  (TASK-022).
- Release workflow: image name lowercased, required by ghcr.io now that the
  repository lives under `CAMARA-CHILENA-INTELIGENCIA-ARTIFICIAL`.
- Repository URLs updated after the move to the CCHIA organization
  (`README.md` badge, `CITATION.cff`, `MASTER_WORKFLOW.md`, `docs/deployment.md`).
- `BaseSensor.stream()` is no longer declared `async def` (mypy inferred it
  as `Coroutine` instead of `AsyncIterator`, breaking `ruff`/`mypy`).
- `tests/e2e/test_demo.py` now uses `asyncio.create_subprocess_exec` instead
  of `subprocess.Popen` (ASYNC220).

## [0.1.0] — 2026-09-21

First MVP release.

## Versioning convention

`MAJOR.MINOR.PATCH`.

## How to update

Every PR adds an entry under [Unreleased], in Added, Changed, Deprecated,
Removed, Fixed, or Security.
