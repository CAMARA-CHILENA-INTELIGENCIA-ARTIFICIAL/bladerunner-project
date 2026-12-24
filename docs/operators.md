# Operator guide

How a person uses the approval tools of Bladerunner. For how a request is built and checked, see
[Signed approval](architecture.md#signed-approval) in the architecture document.

## Rung 4: two signatures

Rung 4 (`terminate`) is a two-person rung (`two_person_rungs` is `[4]` in `policies/policy.json`).
It needs one `request.json`, signed by two different principals that both hold the `@security`
role. There is one request and two signatures over the same bytes; nobody edits the request
between them.

"Two persons" means two distinct principals in `allowed_signers`, each with its own key. Mapping
principals to real people is a governance control of that file: the engine cannot tell whether
two principals belong to the same human (see `SECURITY.md`). See
[Who may sign: `allowed_signers`](#who-may-sign-allowed_signers) for the rule.

In a deployment the request comes from the engine and goes back to it through
`bladerunner-ctl`, which runs in the `controller` container of the `bladerunner-controller` pod
(see [The operator's command](#the-operators-command-bladerunner-ctl)). `$SESSION` and
`$PROPOSAL` are the ids that `bladerunner-ctl proposals list` shows.

1. Fetch the request to sign. This records a checkpoint of what was shown:

   ```bash
   kubectl exec -n bladerunner-system deploy/bladerunner-controller -c controller -- \
     bladerunner-ctl proposals show "$SESSION" "$PROPOSAL" --actor carol --request > request.json
   ```

   `bladerunner approve` reads the proposal from the session's evidence, which lives in the
   `engine` container. Copy the session folder to the workstation first:

   ```bash
   pod="$(kubectl get pod -n bladerunner-system -l app.kubernetes.io/name=bladerunner-controller -o name | head -n 1)"
   kubectl cp -n bladerunner-system -c engine "${pod#pod/}:/var/lib/bladerunner/evidence/$SESSION" "$SESSION"
   ```

2. The first operator signs the request. The signature goes to `request.json.sig`:

   ```bash
   bladerunner approve request.json --key ~/.ssh/carol_ed25519 --evidence <session folder>
   ```

3. The second operator signs the same `request.json` with their own key. The default
   `request.json.sig` already exists and is never overwritten, so the second signature goes
   somewhere else with `--out`:

   ```bash
   bladerunner approve request.json --key ~/.ssh/dave_ed25519 --evidence <session folder> \
     --out request.json.sig2
   ```

4. Hand the request and both signatures to the engine, in one stream on standard input: the
   request first, exactly as it was signed, then the signatures in any order (the verifier sorts
   the principals):

   ```bash
   cat request.json request.json.sig request.json.sig2 | \
     kubectl exec -i -n bladerunner-system deploy/bladerunner-controller -c controller -- \
     bladerunner-ctl proposals submit-approval "$SESSION" "$PROPOSAL"
   ```

   In the engine they become one `ApprovalRequest(payload, (sig1, sig2))`, where `payload` is the
   bytes of `request.json`. The engine verifies the signatures itself and decides. It acts only on a decision that
   required a signature and found it: the answer says `"executing": true`, and
   `bladerunner-ctl hunt status "$SESSION"` shows the action and its verification once it ends.
   A decision that falls short (`propose_only`, for example `second_signer_missing`) is
   recorded and nothing runs.

What the verifier does with them:

- It accepts at most `MAX_SIGNATURES` (4) signatures.
- One bad signature rejects the whole request, even if another one is good.
- It needs two distinct principals with the `@security` role. One signature, or the same
  principal twice, is rejected with `two_person_missing`. A request that was accepted records
  `two_person: satisfied`.
- A signature carries no time. The verifier must receive the request, with both signatures,
  inside the validity window of the request, whose maximum is `approval_validity_s` (600
  seconds in `policies/policy.json`). Sign both and hand them over before it expires.

## The operator's command: `bladerunner-ctl`

`bladerunner-ctl` runs inside the `controller` container. It reaches the controller's operator
socket, and the controller relays each command to the engine, which checks it and verifies every
signature itself. It prints JSON, or the bytes to sign with `--request`; it exits 1 when the
command is refused (the reason is on stderr) and 2 on a usage error.

```bash
ctl() { kubectl exec -i -n bladerunner-system deploy/bladerunner-controller -c controller -- bladerunner-ctl "$@"; }
ctl hunt start --namespace agents --name agent-0 --actor alice          # observe, 30 minutes
ctl hunt promote SESSION --actor carol --request > promote.json         # to enforce: signed
bladerunner approve promote.json --key ~/.ssh/carol_ed25519
cat promote.json promote.json.sig | ctl hunt promote SESSION --actor carol --signed
ctl hunt status [SESSION]
ctl hunt abort SESSION --actor alice     # stops everything now; it does not revert a containment
ctl hunt release SESSION --actor carol --request > release.json         # undo a containment: signed
bladerunner approve release.json --key ~/.ssh/carol_ed25519
cat release.json release.json.sig | ctl hunt release SESSION --actor carol --signed
ctl hunt close SESSION --actor alice     # an idle session, or one whose containment held
ctl hunt extend SESSION --seconds 600 --actor carol --request > extend.json
bladerunner approve extend.json --key ~/.ssh/carol_ed25519
cat extend.json extend.json.sig | ctl hunt extend SESSION --seconds 600 --actor carol --signed
ctl proposals list SESSION
ctl proposals show SESSION PROPOSAL --actor carol [--request]
ctl proposals submit-approval SESSION PROPOSAL < bundle
```

- `hunt start` always opens in `observe` (ADR-015); it has no `--mode` or `--policy`. An open in
  `enforce` relayed by an older controller is refused (`open_is_observe_only`). Only
  a Pod is hunted (`not_a_pod`), in a namespace the policy lists as huntable (`not_huntable`),
  for at most 4 hours, and at most 8 sessions are open at once (`too_many_sessions`). A start
  that fails after the engine opened the session (the sensor ingest or the sensors are not
  ready) is aborted by the controller and leaves nothing open (`ingest_unavailable`,
  `not_started`).
- The evidence of every session shares one quota (768 MiB of the 1 GiB evidence volume). Once it
  is spent, a start is refused with `evidence_quota`, and so are new events and the checkpoints
  of `proposals show` and `hunt extend`; closing and aborting still work. Copy the evidence out
  (`kubectl cp -c engine`) and restart the controller pod. `proposals show` and the extension
  request write at most 128 checkpoints per session (`checkpoint_limit`).
- `--actor` is declared, not authenticated: it is what the session's evidence records. The
  authenticated identity of the person is the Kubernetes audit record of their `pods/exec` into
  the controller container.
- `hunt abort` is never kept waiting by other commands: each local socket keeps two connections
  for an abort, so a burst of signed commands (each may take up to 30 seconds) cannot fill it.
  If the controller does not answer at all, use the emergency-shutdown runbook.
- `hunt close` refuses a session with an action in progress or a containment that was not
  verified (`not_closable`), that was lost since (`containment_lost`), or that the last look could
  not verify whole (`containment_in_doubt`): wait for the next look if a source was silent, release
  it, or use `hunt abort`. An accepted close answers how each containment stands (`containment`). A suspension takes about a minute
  to be verified. `containment_verified` says the rung reached, with `suspension_reason` when
  only the isolation held; one that nobody could read is `containment_unverified`, and the session
  closes at its verifying deadline. A
  `verified` suspension says that the pod is stopped now; an agent that escaped the stop and then
  stopped by itself may have run up to some 32 s after it, with nothing that says so.
- While the session lives its containment is looked at again every 15 s (up to about 30 s with five
  or more containments and a slow API): look for
  `containment_lost` (something does not hold any more) and `containment_rechecked` (a source went
  silent, or came back) in the evidence. Once the session closes, or the engine restarts, nobody
  watches it.
- The engine's detectors propose rung 1 when they detect something (TASK-026). `hunt status` shows
  them under `detectors`: `running`; `failed`, when they could not look at something (the evidence
  has `detectors_failed` with the code: `turn_late` if a look took over a minute); `capped`,
  when nothing failed and there was no room for more detections (`detectors_capped` in the evidence,
  and `detections_capped` in `limits_reached`; a signed release gives room again); `off`, when the session has no named sensor. None of them
  says that the workload is clean: read the verdicts (`source` `detectors` in the evidence) with
  their `gaps` and `coverage`. In `observe` a proposal stays open until you promote, abort or close
  the session, and what is detected meanwhile is written and waits for it. `also_seen` counts, by
  rule and pattern, what the detectors saw and no verdict says (`events`, and the `last` one): a use
  that goes on behind an open proposal, or a second finding in one command. The proposal does not
  list it: read it before you sign. `limits_reached` with `repeat_cap_reached` says that the sensor
  left out repeated uses of destinations it had reported: after a release, an attack that goes on may
  not be shown. `detections` lists what was
  detected, proposed or not: what was detected while the pod was contained is not proposed after you
  release it, so read it before you do.
- **In `enforce` the engine contains by itself**: a promotion starts the open proposal of rung 1, and
  later ones start as they come, with no other signature. `hunt promote` answers before the action
  ends; follow it in `hunt status`, under `outcomes` and `containment`. `automatic` says whether it
  does: `on`; `observe`; `contain_not_granted` or `contain_grant_unknown`; `signature_required` (your
  policy asks for it); or `signature_required_after_release`: once you release, each new containment in that session
  needs a signature. `proposals list` shows what was detected from what happened since; `proposals show --request`,
  `bladerunner approve` and `proposals submit-approval` contain it again, once per signature.
  `signature_required_after_failure`: the engine could not contain the open proposal (it tried 5
  times in some 10 s, or the action was done and did not hold) and will not try it again by itself.
  Read why in `outcomes`, then sign the proposal the same way; look at the pod first. If the status shows something
  applied, you may release it once the incident is over, unless the session is in `verifying`, where nothing is signed: if the
  outcome says `verification: held`, `hunt close` ends it as contained; if not, abort it (below). A signed try that is refused, or that did not start (`thread_not_started`), can be signed again.
  If your policy asks for more corroborations of rung 1 or 2 than a proposal brings (the one delivered
  asks for none), the decision is `propose_only` with `below_threshold`: neither the engine nor a
  signature runs it, though `automatic` says `on`, and while it is open no other opens. Abort the
  session, or lower the threshold and hunt again.
  `action_not_settled` in the evidence is an action that broke half way: read `outcomes` and look at
  the pod. An answer
  with `outcome: execute` and `not_executing: run_by_policy` means that the engine is running it
  itself and your signature was not used.
- **Before you sign a promotion**, read what `hunt promote --request` says on stderr: the proposal that
  is open and whether promoting runs it at once. One that comes before the promotion runs too.
- **The engine tells you what happened** (`notice` in `hunt status`, `operator_notice` in the evidence, and
  a line `operator notice` in the engine container's log). It does so when an action of rungs 1 or 2 is
  `authorized` and when it `ended`, when a proposal waits for your signature (`signature_needed`), when
  what held is lost or in doubt (`containment_lost`, `containment_in_doubt`), when a release ended, when
  a sensor stays in the pod (`sensor_left`), when the detectors fail (`detectors_failed`: they may have
  missed something, so do not wait for a proposal), when the sensor left out repeated uses after a
  release (`repeat_cap_reached`, once per release: an attack that goes on may have no event) and when no signature can run the open proposal
  (`target_changed`: its pod is gone or was replaced; `proposal_not_run`: the policy does not let it, or there is no contain grant). `contained: false` in an `ended` means that nobody
  can say that the pod is contained. `todo` is what is left for you:

  | `todo` | Do |
  |---|---|
  | `look_at_the_pod` | always first: look at it by hand. It may be contained or not, and the agent may be running |
  | `sign_the_proposal` | `proposals show --request`, sign, `proposals submit-approval` |
  | `release` | only after a release that was not whole: sign another `hunt release` to end it |
  | `abort_or_wait_for_the_deadline` | nothing can be signed or released now: `hunt abort`, or let the deadline close the session; then look at `containment_active` |
  | `close` | it held: `hunt close` ends the session as contained |
  | `look_at_the_earlier_policies` | a policy evaluated before ours may let traffic through: read `earlier_policies` |
  | `release_when_the_incident_is_over` | it held, and nothing is urgent |
  | `hunt_again` | this session cannot contain it: `hunt abort`, then `hunt start` on the pod that runs now, and promote it (refused for the seconds that the granter takes to end the first one's right; after `below_threshold`, change the policy first). Signing runs nothing and spends the signature |
  | `undo_by_the_runbook` | only after a release that was not whole, once the session's contain grant ended: it can undo nothing more. Undo the rest by hand: [what stays in place](runbooks/emergency-shutdown.md#what-stays-in-place) |
  | `undo_by_the_runbook_when_the_incident_is_over` | nothing is urgent: it holds, or it may (read `containment_active`), and the session closed or its contain grant ended, so nothing of it can be released by signature. Once the incident is over, undo it as above |

  **A loss or a doubt is no reason to release.** `hunt release` gives the network back and wakes the
  agent, and whoever is contained, or may create policies in the namespace, can cause either. Look at
  the pod first, and release only once the incident is over.
  `hunt status` shows only the last notice, with the loss and the doubt that still stand (`still_lost`,
  `still_in_doubt`) if another notice came after them; `containment` and `release` next to it are the whole state. After some 200
  changes in a session, `doubts_not_told` says that no later doubt is told, nor a loss that went and
  comes back, and it says so again for each containment that follows: look at
  `containment`. The last of the 256 notices that the evidence takes has `last_written`.
  Nothing reaches you outside the cluster yet (TASK-032): follow the log, or ask for the status.
  `operator_notice_failed` means that one did not get through: `not_written`, `channel_failed`, or
  `not_logged` if the log is too slow (the evidence has it; `log_lines_dropped` in the engine's `status`
  counts every line lost so). The notice of an action whose session closed
  meanwhile is only in the log. A close by the deadline or the TTL is not told by a notice: look at
  `containment_active`.
- `--request` (a promotion, a release or a proposal) prints on stderr what does not hold for sure
  and the last notice. Read it before you sign.
- After an engine restart, look at `orphans` in `bladerunner-ctl hunt status`: the sessions it found
  open. Their rights are revoked, what they contained is still contained and unwatched, and their
  evidence ends in `engine_restarted`, unsealed. Look at each target and decide by hand.
- `extension_sensor_delayed` after `hunt extend`: the target's container was restarting when the next
  sensor was due, or ended when it came. It is tried again for 6 minutes; then
  `extension_sensor_not_attached`, or `sensor_left_attached`, says that the session goes on without a
  sensor: nothing it sees from there is "clean".
- `sensor_left_attached` as the answer of `hunt start`: the sensor is in the pod, and the controller
  could not confirm in 30 s who runs beside it, so nobody reads it and the session was aborted. The
  controller's log says why (`target_identity_unknown`: a container that keeps ending, or whose image
  changed; `target_runs_as_sensor_uid`: one that now has the sensor's uid or group). **A pod that
  changed while the sensor was attached is a sign: treat it as one.** An agent that only ends its
  process when it sees the sensor does not stop the hunt where the kubelet goes on saying who ran
  (measured on v1.37): look for its restarts instead. Another `hunt start` on that pod is
  refused (`sensor_running`) until the sensor ends, 4 hours at most. To hunt sooner, the pod must be
  made again, which loses what it holds: first take what you need from it, and if the agent is
  suspected isolate it by hand (a network policy on its label), then delete the pod and start the hunt
  on the one that takes its place. `attach_unconfirmed` is the same with a sensor that may not be
  there: look at the pod's `ephemeralContainers`.
- `events_shed`: the target starts processes or connections faster than the hunt takes them. The
  heartbeats and inventories still come; the missing events are not "nothing happened".
- A loss does not lower the ladder. Before you sign the next rung, read `containment` in the answer
  of `proposals show`: each entry has its `status` and, if any, what was `lost` and what is in
  `doubt`.
- A new sensor after `hunt extend` does not make a suspension held again: nobody watched between the
  two (`sensor_changed`). It stays `unverified`, and the session does not close as contained on it;
  propose another `suspend`, which the new sensor can verify, or abort.
- That other `suspend` is a new fact. The entry of the first one keeps its doubt in `containment`.
- An entry that is `verified` with `verified_rung: 2` says that the isolation holds, and nothing of
  the agent: if its suspension failed or was lost (`lost`), the agent may be running.
- `earlier_policy_present` means that a network policy evaluated before the isolation may let
  traffic through. Read `earlier_policies`; with that policy gone, the next look verifies the
  isolation again.
- M1 hunts **one session per namespace at a time**. A `hunt start` in a namespace that already has
  one, also on another pod, is refused with `attach_invalid`: nothing is attached, the new session
  is aborted on the record and the open one goes on. Close or abort that one first. The same refusal
  can follow an engine that restarted with a session open, until its revoke is acknowledged
  (`revoke: revoked` in `orphans`); if the whole pod was made again, until the granter's reaper
  deletes what is left of it.
- Nothing checks while a session lives that `bladerunner-reserved-exec`, which keeps everybody out
  of the sensor's container, is still in place. Before a hunt, and after any change to the admission
  policies or to the huntable namespaces, run:

  ```bash
  kubectl get validatingadmissionpolicy bladerunner-reserved-exec \
    -o jsonpath='{.spec.failurePolicy}{"\n"}'
  kubectl get validatingadmissionpolicybinding bladerunner-reserved-exec \
    -o jsonpath='{.spec.policyName} {.spec.validationActions} {.spec.matchResources.namespaceSelector}{"\n"}'
  ```

  The first must print `Fail`. The second must print `bladerunner-reserved-exec ["Deny"]` and a
  selector whose values are every namespace of `huntable` in `policies/namespaces.json`. Anything
  else, or `NotFound`: apply the manifests again before you trust a rung 1.
- `hunt extend` needs a signature of a role allowed to extend (`extend_ttl`); the engine checks
  it with the same verifier, signers and nonces as an approval.
- `hunt promote` takes a session from `observe` to `enforce`, in `observing` or `proposal`, with a
  signature of a role allowed to promote (`promote_enforce`: `operator` and `security` in the
  default policy). The signed bytes name the session, its target with its UID, a checkpoint, and
  the session's current expiry; they are valid at most `approval_validity_s` (600 s). An extension
  between the request and the signature, a second promotion (`already_promoted`) or a recreated
  pod refuse it (`promotion_rejected`; the reason is in the evidence). Anything signed before the
  promotion is stale after it. There is no demotion: an `enforce` session ends by close, abort or
  TTL. At the promotion the engine asks the granter for the contain binding once and records its
  answer (`contain_grant`); the reply shows it as `contain` (`answer` `granted`, `refused` or
  `unknown`, and the sender's `outcome`). A session in `enforce` whose contain was not granted
  runs no action: the evidence says `contain_not_granted`, or `contain_grant_unknown` when the
  order left and no usable answer came, so the binding may exist. An open proposal is evaluated again on a new checkpoint.
  The request prints the bytes to sign (payload v2, action `promote_enforce`); sign them with
  `bladerunner approve` and send the bytes and the signature back with `--signed`. One person's
  signature is enough. When it is granted, the contain Role `br-<session>-contain` exists from the
  promotion until the session closes, is aborted or expires, or until the expiry it was last
  granted to, if a signed extension's regrant of it was refused or its answer is unknown; the granter refuses a contain order that is not
  marked as promoted. On the local kind cluster the key `deploy/kind/up.sh` makes under
  `.tools/` signs for `kind-operator@operator`; it is a test key and a real deployment never
  lists it.
- `hunt release` undoes what the session contained, with a signature of a role allowed to
  (`release_containment`: `operator` and `security` in the default policy; no other right implies
  it). The bytes name the contained pod by its UID, the decisions applied, a checkpoint and the
  session's expiry. A signature that expired, was used, or is of another session or containment is
  refused (`release_rejected`; the reason is in the evidence), and every new attempt, also after a
  partial one, needs a new signature. It works in `observing` and `proposal`, so a containment
  that held leaves the session hunting; `nothing_applied` means there is nothing to undo.
  The actuator resumes the agent, deletes the isolation policy, removes the quarantine label and
  puts the Deployment and the HPA back to the values in the evidence, in that order, and stops at
  the first step whose effect it does not see. A Deployment paused before the session stays
  paused. If the pod was replaced, the steps that need it are `*_not_applicable`. A pod with a
  deletion under way keeps its isolation until it is gone from the API (`resume_pod_terminating`,
  or `isolation_policy_kept_pod_terminating` when the deletion began during the release): a
  process can outlive its pod's deletion, and lifting the policy then gives it the network back.
  The wide form also isolates the pod's replacements, which the release cannot list: their
  ReplicaSet must say, for its current generation, that none is being deleted
  (`isolation_policy_kept_replicas_terminating`, or `..._unknown` when it does not say).
  The runbook says how to find and end it from the node ("When `hunt release` ends partial").
  Where the record of a pin was deleted the evidence's value is restored all the same, with
  `*_record_missing`: that may remove a pause the owner put there since on purpose. A pin whose
  answer was lost, on an object still held, is never taken for absent: the release is partial.
  On a Deployment or an HPA that a Flux Kustomization applies, the suspension also sets
  `kustomize.toolkit.fluxcd.io/reconcile: disabled`, which freezes the whole object: no new image and
  no deletion reach it, and its Kustomization still reports Ready. `contain_grant` says it before
  any action (`gitops_object_held`; `no_sign_of_flux` means only that the labels are not there), and
  `gitops_reverify_s` of `policies/policy.json` (120 s; set it above Flux's interval) after a pin the
  evidence says once whether the pins held (`gitops` in `containment_rechecked`: `held`, `not_held`, or
  `unverified` for a pin that could not be read then). A session that closes, or whose release reached
  the annotation, before that says nothing of it. Only what `contain_grant` declared is annotated: an
  object whose labels came or went later is pinned with `*_gitops_not_held`, and Flux may undo that pin.
  The release removes the
  annotation first, unless it was there before, and says of each object where somebody had changed or
  removed it (`*_gitops_changed`, left as it is; `*_gitops_absent`). An owner who sets the same
  `disabled` on an object during the containment loses it with the release, if ours was removed
  meanwhile: the value does not say whose it is, so set it again afterwards. The release does not wait
  for Flux: Bladerunner may stay
  the owner of a field it restored (`gitops_fields_may_stay_owned`), and removing that field from
  Git then has no effect. An object dropped from Git meanwhile stays with nothing managing it.
  For Helm, Argo CD or another controller nothing is set: pause it yourself before the suspension.
  A containment in `verifying` gives no bytes to sign (`not_releasable`). It stays there with no
  verdict while an earlier Calico policy lives in the namespace (`earlier_policy_present`), or after
  a single reading that failed: the verification is not repeated in M1. Its way out is the abort and
  the runbook. A release that could not start (`release_not_started`) spent its signature: sign
  again.
  `hunt status` shows it under `release`: `released`, or `partial` with the steps done and the
  code that stopped it (what to do with each is in the
  [runbook](runbooks/emergency-shutdown.md)). `resume_unverified` means the signal was sent and
  nobody has seen the agent run yet: the sensor says so later, in `release_rechecked`. A release
  with a dead sensor is not blocked, and stays `resume_unverified`.
- There is no `decide` or `execute` command: the engine decides. It runs rungs 1 and 2 only in a
  session a person promoted, and rungs 3 and 4 only with their own signatures.

## Who may sign: `allowed_signers`

The engine counts distinct principals, not people. Whoever maintains `allowed_signers` follows
one rule: **one person, one principal**.

- Each person has exactly one principal (`name@operator` or `name@security`) and one key in the
  file. A principal is never shared, and nobody holds two.
- Every change to the file is reviewed by someone other than the person it adds or changes.
- When a person leaves or loses a key, their line is removed before a new key is added.

A persona field, which would let the engine refuse two principals of the same person on a
two-person rung, is proposed for M2. It is not implemented: until then the rule above is
the only control.

## Signing an approval

`bladerunner approve` shows what is signed, then asks `Sign this request?` (default no).

- `--yes` signs without asking. Without a terminal (a pipe, a script) and without `--yes`,
  nothing is signed and the command exits non-zero.
- It prints at most 64 verdict lines of at most 200 characters each. A request whose verdicts do
  not fit is not signed: read them all with `--show-all`, then sign.
- It reads the session's evidence once.

## Where `ssh-keygen` comes from

The engine and verifier process calls `bladerunner.config.start_signer(path)` at startup, before
it builds an `ApprovalVerifier`. In Kubernetes `path` is
`/etc/bladerunner/signer/config.json`, a file of the immutable ConfigMap
`bladerunner-signer-<10 hex>`, named by its content:

```json
{"ssh_keygen": "/usr/bin/ssh-keygen"}
```

The path is always passed in; no environment variable is read. A missing or malformed file stops
the process (fail closed). The configuration path is logged and recorded in each session's
`session.json` (`signer_config`). A binary that fails the trust check does not stop the start,
but every approval is then rejected with `signer_tool_untrusted`.

On Windows the trust check of `ssh-keygen` is about location only: the path must be under the
Windows directory with no link or junction in it, and its ACLs are not read. Configure only a
folder that only administrators can write to (see `SECURITY.md`).
