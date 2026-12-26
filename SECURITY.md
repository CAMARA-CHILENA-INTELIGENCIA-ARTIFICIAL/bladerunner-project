# Security Policy

## Reporting vulnerabilities

Do not open a public issue. Send an email to `m.baez.c94@gmail.com`
with: a description, steps to reproduce, and impact.

We will respond within 72 hours.

## Responsible use

Bladerunner is designed for defense within infrastructure you own.
It must not be used to attack third-party systems.

## Rules

- Never offensive actions outside the perimeter.
- `observe` mode by default.
- Mandatory auditing of actions.

## Evidence redaction

Observations are normalized and then redacted before they are stored: secrets are replaced by
fingerprints. The details are in
[docs/architecture.md](docs/architecture.md#event-schema-normalizer-and-windows). Its limits:

- Secrets with no shape, such as a random password with no name or context, are not detected.
  There is no entropy heuristic. The docstring of `src/bladerunner/hunt/redaction.py` lists the
  other forms that are not detected.
- The normalizer keeps only the first 64 Ki characters of a text. An agent can pad a command past
  the cut and so hide its end from the stored evidence and from the detectors. The cut is always
  noted (`text_truncated`), so it means "no evidence", never "clean"; detectors (TASK-026) should
  treat `text_truncated` on `exec` and `argv` as suspicious.
- The pod sensor marks an argv it had to cut (too many items, an item over its length, a cmdline over
  the bytes it reads, or the scan budget an agent can force) with `truncated: true`; the normalizer keeps
  that flag in the `exec` event's `fields` and notes `argv_truncated`. The flag is the sensor's, not the
  agent's, but the agent can cause the cut: a truncated argv is partial, so it means "no evidence",
  never "clean". An absent flag is only what the sensor said.
- Redaction is over-cautious at the cut: the whole word that ends a cut text is hidden, and, when
  the cut falls inside a quoted value (an opening `'` or `"` with no closing one before the cut),
  everything from that opening quote, spaces included. The quotes are read twice, from the text's
  start and from the last assignment's name (`key=`, `key:`), so a stray quote earlier in the text
  (`it's pass='…`) cannot pair with the value's opening quote and make it look closed. A long text
  with no spaces before the cut, or a stray quote early in it, keeps only fingerprints after that
  point. A quoted value ends at the first quote of its kind followed by the end, a space or one of
  `,;}])&|<>` (at the cut, only `,;}])`), but not `:`, since `'x':y` is one value to a shell;
  inside double quotes a backslash escapes the next character (`\"` does not end the value), inside
  single quotes it does not, as in a shell. But a single-quoted `\'` before such a delimiter ends the
  value for a shell (`'C:\'`) and not for a language that escapes it (`'it\' s'`), so the value then
  runs to the end of the text, hiding both readings. A first quote of the value's kind glued to more
  text (`"a"b" c d"`, where a shell reopens at the next quote) runs the value to the end of the text
  too. In the pod sensor only, a sensitive assignment inside a quoted value that opens a quote
  closing after it (`key = 'a ; pass= ' b c '`) has the text up to that later close omitted as well;
  a text that reaches the controller without the sensor keeps the inner reading there. At the cut,
  a quote right before it closes nothing (what follows is unknown), and a word glued to an opening
  quote (`x'a b`) is hidden with it.
- A command line given as one free-text string, not as an `argv` list, does not get the rules of
  its command: `mysql -pX`, `docker login -p X`, `curl -ubob:x` and `curl -u` with a user longer
  than 256 characters are hidden only in `argv` lists. `-U` and options such as `-su` count as
  logins only when `curl` comes before them.
- A text that fingerprints make longer than 64 Ki characters is cut after redaction, keeping its
  start, and noted `text_truncated: redaction`: an agent that writes many short secrets can push
  the lines after them out of the stored text. A record that is only partly redacted keeps the
  `length` of the original text.
- Signals of the directed-text filter hold only words of its list, never the agent's text. A text
  with a bidirectional control raises a `bidi_control` signal, since the filter reads text in its
  stored order and not as it is displayed.
- `source` must be the fixed identity of a sensor. A session tracks at most 64 sources; what any
  other source sends is not stored, only counted under `~other`.
- A fingerprint is a keyed HMAC-SHA256, cut to 16 hex digits, with a key of the session that is
  never written to disk. The same text has the same fingerprint everywhere in one session, so two
  events that hold it can be linked; fingerprints of different sessions cannot be compared.
- In M1-B (ADR-011, first stage) redaction runs in the session process, and its cost is bounded by
  the size of a normalized event. The second stage (TASK-024) is a long-lived worker process
  (`bladerunner.hunt.redaction_worker`, `python -I`, empty environment) that an evidence store
  uses when it is given one: the session's fingerprint key travels with each request over the
  worker's stdin, never in argv, the environment or a file. Each session owns its own worker (a
  worker handed to a second evidence store is refused), so one session's hostile events cannot
  delay or lose another session's observations; a request's deadline starts when the worker
  receives it. Past its deadline, or when it fails, the worker is killed and started again; when
  the session is sealed, aborted or past its TTL it is killed without waiting and not started
  again. The observation is then stored only as `[evidence lost: ...]` with its fingerprint: an
  abort never waits for it. The worker
  shares the controller container's user, so it can read what that user can read; it is not given
  the token path and does not open it.

## Signed approval

Irreversible containment needs a human signature (`ssh-keygen -Y`, namespace
`bladerunner-approval`) over a canonical payload that names the evidence the human saw. The
details, the `allowed_signers` format and the limits are in
[docs/architecture.md](docs/architecture.md#signed-approval).

- Only the keys in the allowed signers file count, and only for the roles of their principal
  (`@operator` or `@security`). While the session is open, a rejected approval is recorded in the evidence with its reason;
  once it is closed, the rejection is only logged.
- An approval is single-use, short-lived, tied to one session, one target UID and one checkpoint
  of the evidence.
- "Two persons" (rung 4) means two distinct principals in `allowed_signers`, each with its own key.
  Mapping principals to real people is a governance control of the `allowed_signers` file: the
  engine cannot tell whether two principals belong to the same human. The rule for whoever
  maintains that file is **one person, one principal**: each person has exactly one principal
  and one key in it, a principal is never shared, and every change to the file is reviewed by
  someone other than the person it adds or changes. A persona field that would let the engine
  refuse two principals of the same person is proposed for M2; it is not implemented.
- Python is not a sandbox: these checks do not protect against code that runs inside the
  engine's own process, which verifies the signatures. The signers' private keys never go to the
  cluster: each stays on its person's workstation, where `bladerunner approve` signs.
- `ssh-keygen` must be installed; without it nothing is signed or verified. Its path is fixed per
  OS and never looked up on `PATH`: `/usr/bin/ssh-keygen` on POSIX and
  `System32\OpenSSH\ssh-keygen.exe` under the Windows directory (read from the OS API, not from
  `SystemRoot`) on Windows. A deployment sets it in its signer configuration, a JSON file that
  the engine process loads at startup with `bladerunner.config.start_signer` (in Kubernetes
  `/etc/bladerunner/signer/config.json`, from an immutable ConfigMap; no environment variable): a
  missing or malformed file stops the process, and the path is logged and recorded in
  `session.json`. See [docs/operators.md](docs/operators.md#where-ssh-keygen-comes-from).
  Before its first use the binary must be root-owned and
  not writable by group or others, with every directory up to `/` (POSIX, also after resolving
  symbolic links), or (Windows) the configured path itself must lie under the Windows directory
  with no symbolic link, junction or other reparse point in any component; the path that was
  checked, resolved, is the one that runs. It must also pass a probe for OpenSSH 8.2, run once
  per configured path (a failed probe is run again after `NEGATIVE_PROBE_TTL_S`, 60 s, one at a
  time). Just before every run, once the run holds its process slot (so no wait for a slot
  sits between the check and the start), the trust check runs again. On Linux the binary is
  then opened (`O_PATH|O_NOFOLLOW`), the opened inode is checked again and that inode is what
  runs (`/proc/self/fd/N`), so a file swapped in or hard-linked after the check never runs; on
  Windows and other systems a short window remains between that check and the start (no wait
  for a slot is in it). Configure
  only a folder that only administrators can write to: on Windows the check is about location
  (it does not read ACLs), and some folders under the Windows directory (such as
  `C:\Windows\Temp`) are writable by users. Otherwise nothing is signed (`bladerunner approve`
  exits non-zero) and every approval is rejected with `signer_tool_untrusted`, without spending
  its nonce.
- Single-use nonces are files under `<evidence root>/.approval-nonces/`. On POSIX the directory is
  opened once per consumption (`O_DIRECTORY|O_NOFOLLOW`), checked with `fstat`, and the nonce file
  is created relative to that descriptor (`dir_fd`): a directory swapped for a symbolic link
  fails closed. Windows has no `dir_fd`: the directory is checked (no symbolic link, junction or
  other reparse point) just before the file is created by its path, so a short window remains.
  Keep the evidence root writable only by the service account.
- Approving does not execute actions by itself: the policy engine does, after it settles the
  approval (see below).
- OpenSSH 8.2 or later is required: signed approvals use `ssh-keygen -Y find-principals`, which
  older versions do not have.

## Policy engine

The policy engine (`bladerunner.policy`) is the only path from a proposal to an actuator. It is
deterministic and the model never holds the kill switch: rungs 3 and 4 need a human signature.
How it decides is in [docs/architecture.md](docs/architecture.md#policy-engine). Its limits:

- Python is not a sandbox. Code that runs in the controller's own process can forge a capability
  (`object.__new__`), reach the engine binding, or patch a class after the engine checked it.
  A subclass that redefines `GuardedActuator.apply`, `revert` or `_guard` is refused when it is
  created, the engine refuses an object whose type (not its `__class__`) is not a
  `GuardedActuator` subclass, whose class carries another `apply`, `revert` or `_guard`, or whose
  instance carries one of them (at construction, and again before each call: `actuator_tampered`).
  It calls the base's `apply` itself, and the base calls `_guard` through the class, so neither an
  `apply` nor a `_guard` set on an instance runs. A hook can still lie in what it returns: the
  engine records `canceled` only when the order's token was canceled before the base started the
  hook, or sent the order for `RemoteActuator` (`CancelToken.canceled_before_start`). Any other
  `canceled`, from a hook that canceled its own token or with an abort that landed while the hook
  ran, is recorded as `canceled_after_start` with the entry left `authorized`: it may have been
  applied (TASK-024).
  Whoever holds the binding can MAC any decision: the binding is the root of trust of the
  session. The capability and the MAC stop a mistake or an unwired caller, not hostile code in the
  same process.
- The capability issuer is private (`_issue_capability`, not in `__all__` and not re-exported
  under a public name). A static test (`tests/test_policy_static.py`) checks that only the engine
  applies an actuator, that nothing outside the actuators module and the engine references the
  issuer, that nothing but `GuardedActuator` and the engine reaches an `_apply` or `_revert` hook
  (so neither `actuator._apply(order)`, which needs no capability, nor
  `PolicyEngine._apply(...)` passes), that nothing calls `revert` and that the process killer is
  never instantiated. It is syntactic. It does not catch aliasing, `getattr`, `importlib` or
  `__import__`, or `from bladerunner import policy` followed by `policy.actuators`.
- The capability and the static test stop an unwired caller in `src/` and `examples/`. They do not
  stop code running in the controller's process that uses Python's reflection: that is outside the
  threat model, and hostile agent data cannot reach it.
- `containment_active` lists every action the session authorized. Each order carries a cancel
  token (`hunt.gate.CancelToken`) that the session cancels when a close is requested (an abort,
  at once and without a lock), when its TTL is due and when the action's deadline passes; the
  token also refuses by itself past that deadline. The actuator asks it before the hook and must
  ask it again just before each call that changes the cluster. The status `canceled` means that
  the token was canceled before any attempt started: nothing was applied. The status `authorized`
  still means that the action may have been applied. The window that remains is a call the
  actuator already made (or passed the token for) when the cancel arrives: it is not undone. The
  actuator process is told with a signed `cancel`, sent once, outside the abort path, also when the
  engine has stopped waiting for the action's answer: an order that was not answered stays watched
  until it expires, and past its expiry the actuator makes no further call. A `cancel` that does
  not arrive leaves only that expiry and the action's own 20 s (35 s for `suspend`).
- Two actions of one session can overlap on the same pod. The engine waits longer (26 s; 41 s for
  `suspend`) than an action normally takes (20 s, or 35 s for `suspend`, and the 5 s of its last
  call), so this needs a lost answer, an
  actuator that cannot be heard or a slow API: the 5 s apply to each step of a call (the
  connection, the TLS handshake, each read), so one that is slow in several steps can outlast the
  26 s. Before the session acts again the engine sends the `cancel` of the earlier
  action, but it does not hold the new action back if that `cancel` gets no answer, and a call the
  earlier action already made is not undone. The earlier action can then go on writing until its
  deadline or its order's expiry, 30 s at most after it was signed, and its last call can land
  after the new action's, or after a verification.
- The target is resolved again just before an action, but a window remains between that check and
  the action. The Kubernetes actuator puts the UID of the object in every write as a precondition
  (`metadata.uid`), so the cluster refuses a change to another object. It also compares the owners
  the order names with its own reads, once, before its first write: an owner reference that changes
  after that is not seen. It cannot list HPAs, so one that the order does not name is not seen
  either. The resolver never
  runs under the session's lock: the verifier reads the UID in `check`, `prepare` and its own
  settlement before it takes the lock, and the check under the lock compares that value. A
  resolver that fails is a refusal: `target_unresolved` (`DecisionRefused`) at `propose`, where
  it is recorded as a `policy_decision` reject, and at `execute`, before the decision is used;
  `target_unresolved` for an approval too: an unknown UID is not evidence that the object was
  recreated.
- A held containment that is left in `verifying` past its deadline aborts with
  `unverified_action: true`. The deadline governs until the operator concludes the session or
  continues the hunt. The label is noisy, but it fails closed.
- What hostile requests can write to the evidence, and what they cost, is capped. Rejected approvals are
  capped at 16 per proposal and 256 per session, then only counted
  (`approval_rejections_suppressed`). `ssh-keygen` runs at most `MAX_CONCURRENT_SSH_KEYGEN` (4)
  processes at once per process; a run that finds no free slot within `SSH_KEYGEN_SLOT_WAIT_S`
  (5 s) starts nothing and the approval is rejected with `signer_busy`, without spending its
  nonce. One signature costs at most one `find-principals` and `MAX_FALLBACK_PRINCIPALS` (8)
  `verify` runs, whatever the `allowed_signers` file holds.
- `thresholds.json` counts the distinct detectors of the corroborating verdicts, not the verdicts:
  two verdicts of one detector count once. It has no confidence field.
- A corroboration is a claim of whoever proposes (`Proposal.corroborations`), recorded as
  `declared_by: "proposer"`, unless it cites the event that the detector it names wrote (ADR-012,
  `declared_by: "detectors"`). In M1 both count on rungs 3 and 4, where a person signs. So rungs 1
  and 2 cannot ask for any (`min_corroborations` above 0 there does not load), and on rungs 3 and
  4 the floor of one verdict is a claim the human signs: `bladerunner approve` shows each verdict
  before signing, the signed payload (v2) carries `corroborations_sha256`, and the verifier and
  the engine reject an approval whose hash is not that of the recorded verdicts.
- The legacy `enforce` mode of the v0.1 watcher is disabled, so nothing in the repository kills a
  process on its own.
- Every session the engine socket opens is `observe` (ADR-015): `session.open` with `enforce` is
  refused (`open_is_observe_only`) and `bladerunner-ctl hunt start` has no `--mode`. Only a signed
  `promote_enforce` approval, verified like any other, takes a session to `enforce`; the in-process
  `HuntSession(mode=Mode.ENFORCE)` constructor stays for tests and the in-process demo, and no
  deployed path builds one. The trust boundary is the engine socket. The contain grant is asked
  once, at the promotion, and the order marks the session promoted; the granter refuses a contain
  order without that mark (`not_promoted`).
- The contain grant is a Role per session, `br-<session>-contain` (ADR-015 items 5 to 8): each
  rule names one group, one resource and, but for `create` on `crd.projectcalico.org` network
  policies, one object: the target pod, the ReplicaSet, Deployment and HPA that own and scale it,
  and the session's isolation policy `br-<session>-isolate`. The granter resolves those owners
  with its own reads (the pod's uid must be the order's; two HPAs are refused), never from the
  order. The namespace-wide `bladerunner-session-contain` cluster role is gone. Admission
  policies pin the Role's shape (`bladerunner-session-role`), its binding
  (`bladerunner-session-rolebinding`), the one Calico policy the actuator may create or delete
  (`bladerunner-isolation-shape`: its name, the session label of that same session, order 10, one
  Deny rule each way, no update), the selector the actuator writes, checked against the session's
  contain Role, the parameter of `bladerunner-isolation-policy` (for anyone else it checks only
  that a session-labelled policy carries a narrow or wide selector: it bounds the actuator)
  (the narrow form, or the wide one only with the hash the Role holds; with no contain Role or
  two in the namespace it refuses), and the fields it may change (`bladerunner-actuator-writes`:
  never an image, a template, `spec.replicas`, an HPA's `minReplicas` or `maxReplicas`, or the
  pod deletion cost; the HPA pin is `selectPolicy: Disabled` in both directions of its behaviour,
  every other behaviour field as it was). Raising an HPA's bounds would scale out the suspect into
  pods that carry no quarantine label; a low deletion cost with a scale-down would let the
  ReplicaSet remove the quarantined pod. A signed extension regrants contain only for an order
  marked promoted and never widens or moves its scope: the granter checks the scope its contain
  Role names again with its own reads, and anything added, removed or changed, or a contain Role
  or binding that is gone, is refused (`scope_changed`), leaving contain to expire at its old
  expiry; the engine records the answer (`contain_regrant`) and stops treating contain as granted
  from then on. An ok to a contain order that names no scope is never read as granted
  (`scope_missing`). Revoke, the reaper and
  the emergency shutdown runbook delete the contain Role and binding, never the containment; the
  runbook prints what each contain Role named before deleting it, also one that a compromised process
  asked for again while the runbook ran. A Role that came and went between two of its passes is not
  seen: what it left shows only in the list of the containment in place, and only the audit log of
  the API, which this repository does not configure, would tell it. The annotations of that Role are
  the granter's word: the runbook shows them escaped, and `bladerunner-session-role` holds the uids
  to their shape.
- The form of the isolation is decided by the granter, which takes no data from the suspect
  (ADR-016 items 1 to 3). The wide form, which also covers every pod with the target's pod
  template hash so that a replacement is born isolated, needs a Deployment of one replica with no
  rollout, a ReplicaSet of one replica, the hash read from the ReplicaSet's label and equal to
  the one its immutable selector holds, and every live pod with that hash owned by that
  ReplicaSet with at most one of them; any doubt is narrow. Only live pods are listed: ended pods
  are not isolated by either form, and listing them would let the suspect, by getting itself
  evicted again and again, fill the list and force narrow. Only then does the contain Role
  carry the hash, and a regrant copies it. The engine asks again right before an action that
  isolates and the answer can only narrow the form; without an answer it is narrow. A narrow
  isolation writes `replacement_not_covered` before the action. One contain grant lives per
  namespace: the granter refuses a second one and the engine refuses the promotion, and a contain
  regrant never runs at the same time as an action of its session, since admission refuses the
  isolation policy while the contain Role is being made again. An extension does not wait for a
  regrant held that way: it answers `queued` within its usual wait, and the regrant's answer is
  recorded when it comes. A queued regrant whose session is over (closed, aborted or past its
  expiry) never leaves (`session_closed`), so it cannot make the contain Role and binding again
  between the close and the sweep's revoke.
- The isolation itself is the actuator's `isolate_network` (ADR-016 item 5): it reads the pod's
  uid, creates `br-<session>-isolate` in the order's form (it builds the object; the hook chooses
  neither name nor spec) and then sets the quarantine label. The wide form acts when it is
  created, which is why the uid comes first. A policy already under that name is taken as made
  only if it is identical but for the default tier, else refused (`isolation_policy_differs`) and
  never overwritten. The result says what was applied and that it is not verified
  (`isolation_not_verified`): nothing yet reads the isolation back, so no isolation is reported
  as held. In one run on kind, with the product's granter, actuator and admission policies: no new
  connection got through later than 0.6 s into the second in which the policy was created, under
  a Kubernetes NetworkPolicy that allows everything; the node's address stopped answering; a pod
  of another workload kept its network; and a pod of one replica that filled its own `emptyDir`
  was evicted and its replacement, with no quarantine label, got nothing through (30 probes).
- Residual risks of the contain grant (ADR-015, consequences), accepted for M1:
  - without the `bladerunner-isolation-shape` admission policy or its binding, the actuator can
    create any Calico network policy in the namespace while a contain binding lives (an
    unlabelled one escapes `bladerunner-isolation-policy`); without
    `bladerunner-isolation-policy`, it can write any selector into `br-<session>-isolate`.
    `deploy/kind/up.sh` checks both bindings and the parameter reference of the second, and both
    fail closed. The companion's refusal of an update was not reached on kind: RBAC refuses the
    actuator's update and patch first (measured), and the companion is a second check;
  - `bladerunner-isolation-policy` matches every user's create of a labelled Calico policy, an
    administrator's included: one labelled with a session is refused unless that session's
    contain Role is the only one in the namespace. Unlabelled policies never meet it, so a missing
    Role blocks no one else, and a session's policy can be deleted after its Role is gone;
  - a namespace user can no longer undo an isolation through the quarantined pod's labels or
    through a Calico policy evaluated before it (ADR-016, third amendment; measured on kind with
    the stock `edit` role plus Calico rights). One with rights on Calico policies still can by
    deleting `br-<session>-isolate` or raising its order above 10 (next item: declared and
    detectable, not prevented). `bladerunner-quarantine-label` refuses,
    through `pods` and `pods/status`, any change or removal of a quarantined pod's quarantine label
    by anyone but the actuator and any change of its `pod-template-hash` (adding one to a
    quarantined pod that had none is refused too, the actuator's included, while the actuator's
    change or removal of the quarantine label is admitted: both measured on kind), and
    `bladerunner-calico-precedence` refuses a Calico network policy, created or updated by anyone
    but the actuator, in another tier or at order 10 or below. Both are scoped to the huntable
    namespaces, which `deploy/kind/up.sh` checks. Members of `system:masters` are exempt from both,
    so a person can still release by hand; kind's own administrator (`kubeadm:cluster-admins`) is
    not a member and impersonates the group (`--as=<name> --as-group=system:masters`). The
    exemption therefore reaches anyone who may impersonate groups (`impersonate` on `groups`; on
    kind with its default roles, only `cluster-admin`, and other clusters may grant it to other
    roles): any future role with that right is exempt too, and the audit log records
    the real user next to the impersonated one. Before M2 the target cluster must be checked to
    allow `--as-group=system:masters` (some managed providers restrict it); if it does not, a
    configurable break-glass group needs an ADR, not a name fixed in the YAML. What they
    write, global policies and cluster-wide tiers remain the administrator's: the isolation's
    verification lists the policies of the namespace evaluated before ours (`earlier_policies`)
    and does not hold while one of them may let traffic through, but it does not see the global
    ones, which the granter has no right to read. A policy with
    no order is evaluated last and admitted;
  - those two policies do not cover a user with rights on Calico policies who deletes or edits
    `br-<session>-isolate` at an order above 10, deletes the contain Role or binding (the actuator
    is then refused, which fails closed), or, having read a session id from a Role's name, creates
    the RoleBinding `br-<session>-contain` first (the granter answers `binding_mismatch`, and the
    contain Role it made stays until the reaper, blocking other contain grants in the namespace).
    Such a user can create `br-<session>-isolate` first only above order 10, which the actuator
    then refuses as different. A session label proves nothing about who wrote a policy (one can be
    created unlabelled and labelled later): the isolation's verification and its release must
    identify the policy by its exact spec, and a release must fail visibly if the label is gone;
  - `isolate_network` does not pin: a rollout gives pods of a new template hash that neither form
    covers. The Deployment pin of `suspend` (ADR-016 item 5, rung 1) covers it; after a rung 1
    that held, the next step named is `isolate_network` again, which finds the isolation in
    place;
  - the pins (`k8s/pins.py`, measured on kind, K9): a paused Deployment held a template change
    and a pinned HPA a scale-down made by the administrator, while the control Deployment lost its
    pods to each. They do not hold a change of `spec.replicas` by hand or another autoscaler;
  - the pins can be undone during the session by anyone with rights on the objects (measured on
    kind): a resume of the Deployment and an edit of the HPA's `behavior` are admitted, as for the
    isolation: declared and detectable, not prevented. A pin retried after that answers
    `*_pin_reverted`, never `*_pin_present` (a pin is said in place only while the object holds the
    pinned value, read back from the API's answer), and the session's repeated verification
    (ADR-016 item 7) reports `pin_reverted`. On a Deployment or an HPA that carries both labels of
    a Flux Kustomization, the pin's own patch adds `kustomize.toolkit.fluxcd.io/reconcile: disabled`
    (ADR-016 item 8, `k8s/gitops.py`), measured to hold the pins 40 of 40 times. It freezes the
    whole object: while it is there Flux applies no security fix and no deletion to it, and still
    reports Ready. The grant says so before any action (`gitops_object_held`; without the labels,
    `no_sign_of_flux`, which is not "not managed": they can be removed or copied, and whoever can
    write them can have an object of theirs frozen by a suspension). The admission takes that one
    key and value only with a pin, but it cannot tell the session's from the owner's: a compromised
    actuator could remove an owner's `disabled` from an object its contain Role names, and could leave
    such an object frozen: the pin is asked for when the annotation is written, and undoing the pin
    later with the annotation left is what a release does where it was the owner's. An object whose
    labels came after the grant is pinned and not frozen: nobody was told that it would be
    (`*_gitops_not_held`, Flux may undo the pin). Where the answer of a suspension was lost, whose
    the annotation is stays in doubt for the whole session, whatever the labels or a later suspension
    say, on an object the grant declared: the release stops at `gitops_release_prior_unknown` and a
    person decides. Helm, Argo CD
    and other controllers were not measured (`not_achievable`): their objects are not annotated and
    may undo a pin, which the repeated verification reports. The ReplicaSet is never pinned: the
    pod deletion cost is not admitted, and on a pod that is not Ready it would not protect it
    anyway (`pin_replicaset_not_admitted`, `pin_replicaset_ineffective_notready`);
  - each pin records the prior value in the annotation `bladerunner.io/pin-<session>` of the
    object, which anyone with rights on that object can write, before the pin too (the session id
    is in the sensor's name). The record is never trusted: a pin that writes answers the prior
    value it read (`*_pinned`), for the session's evidence: `suspend` writes it as a note of
    `action_finished` (`deployment_prior_paused` or `deployment_prior_unpaused`), and the release
    must take it from the first `action_finished` that has one; a pin that finds
    the record and the object pinned answers `*_pin_present` with no prior value, since the record
    may not be the session's. A release takes the prior value from its caller, and a record that
    disagrees with it (`*_record_differs`), or none while the object is still pinned
    (`*_record_missing`), does not stop it: the evidence rules, and the note says so. A pin whose
    answer was lost has no prior value: if its object is held, with or without a record, the release
    is partial (`*_release_prior_unknown`). An HPA with one direction still `Disabled` counts as
    held, or is left so with the note `hpa_partly_disabled`; the watch after a release names the HPA
    in `in_place` only with both directions held (`hpa_unread`: not known). A record written before the pin, with the
    object not pinned, is answered `*_pin_reverted`, never as a pin in place; one of another
    shape, longer than any pin writes or nested deep, is a code (`*_pin_unreadable`,
    `*_record_differs`), never an exception. A 404 is `*_not_applicable` only for the
    verb's own object, and a pod or an HPA that is gone does not stop the Deployment's pin or its
    release, which is anchored on the Deployment's uid (ADR-016 item 9). The HPA's pin is
    admitted only from the `selectPolicy` values the granter read and wrote into the contain Role,
    and its release only back to them (`bladerunner-hpa-pin`, measured on kind): a compromised
    actuator cannot leave an HPA with a policy its owner never set. An HPA changed after the grant
    is not pinned (`hpa_pin_refused`). While two contain Roles live in a namespace both must
    agree, so one left by another session refuses the HPA's release until the reaper removes it;
    it fails closed. Why the HPA is pinned at all (ADR-013 item 1): measured on kind without it, an
    HPA scaled the paused Deployment 2 to 4 and 1 to 3 during the session, with new pods neither
    labelled nor suspended. An HPA of the scope the action could not pin adds `scale_not_pinned`: the stop
    still happens, and it is never recorded as rung 1. The pin does not hold a `minReplicas`
    raised above the current count (the HPA applies the floor before its behaviour): that needs
    rights on the HPA, like any other undoing of the containment;
  - the signed release (ADR-016 item 9): only a signature of a role with `release_containment`
    starts one. The controller relays it and holds neither `K_act` nor a right on any of the
    objects, so compromised it can withhold a release or repeat the bytes, which are refused, but
    not release (measured on kind). What stays open: a containment left in `verifying` without a
    verdict is not released by signature (abort and runbook), and the suspect, or whoever may edit
    the namespace, can cause that at will: an earlier Calico policy (`earlier_policy_present`) lasts
    as long as it exists, and one failed reading is enough, since the verification is not repeated;
    the resume container runs with the agent's uid, so an agent that is awake may kill it and spend
    the three attempts of the session: the network stays closed and the runbook ends it; a pod
    replaced before an extension leaves the contain Role with its first expiry (`scope_changed`),
    and from then on the release is refused (`contain_not_granted`); a pod with a deletion under way,
    or, in the wide form, a ReplicaSet that counts a pod being deleted or does not say, holds the
    release partial with the isolation kept (`resume_pod_terminating`,
    `isolation_policy_kept_*`): fail-closed, since a process can outlive its pod's deletion, but
    whoever may delete pods, or hold one with a finalizer, can delay the release that way, and a
    deletion that begins in the few calls between the last read and the policy's delete is not
    seen; once the pod is gone the release reports complete, and a process that survived on the
    node (measured once, with no network) keeps its CPU and what it holds open; after a complete release a late
    stopper cannot be undone by signature (`nothing_applied`, runbook), nor can a suspension or an
    isolation with no answer whose writes reach the API after the release found nothing: `release_rechecked` says what
    is in place for ten minutes at most, and the way out is the abort and the runbook; an abort or the TTL during a
    release leaves its end unknown: the close says so, and what the actuator answers later is only
    in the engine's log; that the HPA returns only to its prior values rests on nobody else giving
    the actuator rights on HPAs, since with no contain Role in the namespace `bladerunner-hpa-pin`
    allows (a refusal there would refuse everyone's changes), and only
    `bladerunner-actuator-writes` then limits the fields; a resume is counted from the exit code
    of the resume container, started after every stopper ended, and confirmed only by the sensor
    (`resume_unverified` until then); a stopper that starts after the release is detected and
    declared, not prevented; a changed label or policy, or an HPA that now scales something else,
    stops the release until a person looks;
  - the actuator may remove the target's quarantine label, or change its value, while it holds
    the grant: that undoes the isolation. It is no more than the `delete` it already holds on
    `br-<session>-isolate`, and it ends at revoke or at the reaper;
  - the `bladerunner-session-role` policy cannot check that the Deployment or HPA it admits are
    the target's real owners: it trusts the granter's reads, as the annotations record them;
  - an HPA created after the grant is not covered: the Role names the HPA that existed then, and
    a signed extension refuses to add it (`scope_changed`, contain then expires);
  - a suspect that may create HPAs in its namespace can block the contain grant, and any regrant
    of it, by adding a second HPA on its Deployment (`ambiguous_hpa`, `scope_changed`):
    containment then fails closed into "not achievable". The test agent's ServiceAccount holds
    no such right. An HPA that targets the ReplicaSet directly, or the Deployment through an API
    group other than `apps`, is not found either: there is then no HPA rule, and no HPA pin;
  - the HPA pin on an HPA that had no behaviour admits exactly the defaults the API fills in
    (`autoscaling/v2`, measured on Kubernetes 1.37): a later change of those defaults refuses the
    pin, it never widens it. The Deployment's spec is compared field by field: a `DeploymentSpec`
    field that a later Kubernetes adds is not compared;
  - the granter's `get` on pods lets it read the literal `env` of the pods of the huntable
    namespaces (no Secret, but any value set inline); its `list` on pods and ReplicaSets, to decide
    the isolation form, reads the same objects, filtered by label and at most 500 at a time. Its
    `get` and `list` on Calico network policies, to read a containment again, show it every
    policy of those namespaces; it can write none;
  - anyone who may create pods or ReplicaSets in the namespace can force the narrow form: one live
    pod with the target's hash (`hash_shared`), or more than 500 ReplicaSets matching the
    Deployment's labels (`list_too_long`). This denies the wide form, never widens it, and the
    narrow one is declared (`replacement_not_covered`). The suspect itself cannot: it holds no
    such right, and its ended pods are not listed;
  - an HPA in the scope is not part of the decision: one whose `maxReplicas` is over 1 can scale
    the Deployment after the check (the suspect can drive its load), and the siblings born then
    from the same ReplicaSet carry the hash and are isolated too. They are the same workload;
    taking the HPA into the form is left for a later change;
  - a Role that carries only the label `bladerunner.io/mode=contain` would make the granter
    refuse every contain grant in its namespace (`contain_grant_in_namespace`) and the isolation
    policy refuse every session's policy there. `bladerunner-session-role` matches a Role with a
    mode label too, so only the granter can make one (refused on kind for the administrator), and
    it holds a contain Role's hash annotation to the shape of a hash, on a Role with a Deployment;
  - a suspect with more than one replica, or one behind an HPA that scales it out with CPU load
    before the promotion, gets the narrow form and can still escape the isolation by getting
    itself evicted: this is declared (`replacement_not_covered`), not prevented;
  - after the check before an action turns wide into narrow, the contain Role still holds the
    hash, so admission still accepts the wide form for that session: a compromised actuator could
    isolate the healthy pods of the same ReplicaSet, never another workload's unless its template
    is identical;
  - the granter's refusal of a second contain grant in a namespace reads the Roles before it
    creates one: two grants for different sessions handled at the same instant could both pass.
    The engine sends grants one at a time, so this needs two engines;
  - a contain grant of a session whose engine restarted leaves its Role in the namespace until
    its revoke or the reaper: until then no other session there can be granted contain;
  - the isolation targets `crd.projectcalico.org/v1` only: `projectcalico.org/v3` through the
    Calico API server is an aggregated API that admission does not see, and the contain Role never
    names it;
  - RBAC cannot name an object on `create`, so the `create` rule on `crd.projectcalico.org`
    network policies has no `resourceNames`: what bounds it is the two isolation admission
    policies (the first item above), which fail closed;
  - a Calico `Deny` stops new connections only: a connection the suspect established before the
    isolation goes on (measured on kind), and every isolation result says so
    (`established_connections_may_persist`);
  - a target that already ended gets the isolation only in the wide form, which covers its
    replacement; in the narrow form nothing is applied (`target_ended`), since the narrow policy
    would select no pod;
  - `resourceNames` on `patch pods` names the pod but does not limit which fields change: the
    fields are bounded by `bladerunner-actuator-writes`, and the same holds for the Deployment
    and the HPA;
  - the suspend container (TASK-016, ADR-016 item 6, `k8s/suspend.py`): the contain Role gains
    `patch` on the target pod's `pods/ephemeralcontainers`, and nothing else on that subresource
    (no `pods/log`: the result is the container's exit code in the pod's status, never text the
    suspect can write). That patch could add any container as any uid; the
    `bladerunner-stopper-attach` admission policy, which has no parameter and matches the
    actuator only, pins it to one shape: one per patch, named `br-stop-<session>-<n>` or
    `br-cont-<session>-<n>` for the session whose quarantine label the pod already carries, `n`
    from 1 to 3, the stopper image by digest, its own entrypoint with exactly `["stop"]` or
    `["cont"]`, no environment, mount or terminal, the default termination message, the uid and
    gid of the container it targets (never 0 or 61000), restricted, in a pod with
    `shareProcessNamespace: true` in a namespace that enforces the restricted Pod Security
    Standard, and one at a time (a resume is never blocked by a stop container that did not end).
    Measured on kind: each deviant field is refused, by the policy or, for a mount, a missing
    target, root, privilege escalation, an added capability or another seccomp profile, earlier by
    the API's validation or the Pod Security Standard. The actuator refuses before writing
    anything (`suspend_not_achievable_<reason>`) a pod that does not share its process namespace
    (the agent would be PID 1, which ignores `SIGSTOP` from inside), has a liveness probe or any
    exec probe, does not declare its uid and gid, runs as 0 or 61000, has a live container of
    another uid, or when the deployment does not declare `kernel.yama.ptrace_scope >= 1` (a
    setting the actuator is given, not something it reads). The stopper reads the node's own (the
    setting is not namespaced, and a restricted pod reads it) and, before a `stop`, signals
    nothing when it is under 1 or unreadable (exit 11, `suspend_not_achievable_ptrace_scope`):
    a wrong declaration fails closed. It waits for the container on its
    own clock (`STOPPER_WAIT_S`, 15 s) and reads its exit code: only 0, and 7 in a pod that shares
    its namespace (PID 1 is then the pause process), are `suspend_stopped*`; a container that did
    not end or start in time, or any other code, never is. "Stopped" is what the stopper saw when
    it ended: held needs the pod sensor's counters, which its heartbeats now carry (below), and the
    verification that reads them (ADR-016 item 7, below). The stopper
    runs as the agent's uid, so the agent can stop or kill it (the wait bounds that), send
    `SIGCONT` later, or force a code that is not 0 (rung 2 instead of rung 1): declared, not
    prevented. A stopper the agent stopped stays in the pod and is woken by any later `SIGCONT`
    of its uid, a resume's included: before each signal the stopper reads its own age (its start
    time against `/proc/uptime`, so time spent stopped counts) and past `MAX_AGE_S` (10 s, under
    the actuator's 15 s wait) or when it cannot tell, it signals nothing and exits 10
    (`suspend_stopper_stale`, unverified); and a resume's exit 0 counts (`resume_unverified`) only
    once no `br-stop-*` of the pod is left that has not ended (`resume_stopper_live` otherwise).
    Measured on kind: before this, the woken stopper ran a whole stop after the resume and the
    agent stayed stopped. A stopper that never started (`ErrImageNeverPull`) and starts later has
    a young age; the resume is then not counted while it lives. Such a stuck stopper also keeps
    every later session's stopper out of the pod (the policy admits one live at a time), forcing
    rung 2 on that pod until a resume, for any session. The suspension action has its own
    deadline (`SUSPEND_DEADLINE_S`, 35 s): the pins, the label, the isolation and its
    verification take the ordinary 20 s, and the stopper's wait, which the agent can force whole,
    comes after them. Each container stays in the pod's spec for good and draws on the pod's
    memory while it runs. The session in the stopper's name is read from the pod's quarantine
    label, which the actuator itself may set to any session: a compromised actuator can therefore
    keep adding stoppers to the pod it holds, always one live at a time and in the same shape,
    which grows that pod's spec; the bound of three per session holds the product's actuator only;
  - the order inside rung 1 (TASK-016 b9, ADR-016 item 5, D10): `suspend` pins (the Deployment,
    the HPA, the ReplicaSet's declaration), isolates, reads the isolation back (the session's
    policy as the order's form builds it, the pod with the session's quarantine label and no
    deletion under way) and only then attaches the stopper. The read back is of API objects
    (`isolation_objects_in_place`): it does not say that Calico programmed the dataplane or that no
    policy is evaluated before ours, which the checker lists. The pod is read before any pin,
    so a scope that fails its check writes nothing; a pin refused afterwards for its own object
    (recreated since the check) is that pin's failure and the pod is still isolated. If the action
    ends with an error after a pin, its answer keeps the pins' notes, prior values included, for
    the release. An
    isolation that is not in place stops before any stopper (`partial_isolation_not_in_place`,
    `suspend_not_attempted`). The answer is `suspended_and_isolated` only when the stopper said
    stopped, and the engine records rung 1 only for that answer and a check that held; any other
    suspension (not achievable, unverified, refused, unknown, cut) is recorded at rung 2, the
    isolation, with its reason (`containment_verified` carries `isolation`, `suspension`,
    `suspension_reason` and `next`). The session refuses any other pairing of rung and
    suspension. A pin that fails is recorded and does not stop the isolation. The read back is
    the actuator's, through the API: whether the containment held is the checker's. A
    stopper the agent stopped can still signal for up to `MAX_AGE_S` after its own start, which
    may come after the actuator gave up on it: so `action_finished` of a `suspend` carries
    `signal_sent`, true whenever a stopper may have run (an exit 8 and a timeout included, and
    any answer the engine did not get whole), and the release sends `cont` and re-reads the
    pod before it counts a resume. Rungs 1 and 2 have the same authority: the loader refuses a
    policy that signs, or asks two persons for, one of them and not the other, and the rule that
    no rung is empty and no action moves down keeps `suspend` at rung 1 and `isolate_network` at
    rung 2; a signer role that lists one of rungs 1 and 2 and not the other is refused too. A
    policy's `containing_s` must be at least 55 s (loader and schema): the cancels of earlier
    orders (6 s at most), the order's connection (5 s), the engine's 41 s wait for `suspend` and
    3 s of margin, or the session would abort while its actuator still works and lose
    `signal_sent` and the pins' prior values;
  - the sensor's admission is two policies (the Lb8 fix round): `bladerunner-sensor-attach` has no
    parameter, matches the controller only, and pins the sensor's whole shape;
    `bladerunner-sensor-target` takes the observe RoleBinding as a parameter, checks the
    session's target pod and names, and allows when the namespace has no observe binding
    (`parameterNotFoundAction: Allow`). The API resolves a parameter before the match conditions,
    so a Deny there had refused every patch of `pods/ephemeralcontainers` in a namespace without
    an observe binding, the actuator's stopper and an administrator's `kubectl debug` included,
    in every namespace of the cluster (measured on kind). Allowing is safe: the controller's only
    right on that subresource comes from the observe binding itself, so without one RBAC refuses
    its patch (403, measured), and the shape policy still holds whatever it adds. Neither policy
    applies to anyone but the controller. So in any namespace, with or without a session, anyone
    else (the actuator aside, which `bladerunner-stopper-attach` refuses that uid) who holds
    `patch` on `pods/ephemeralcontainers` can attach an ephemeral container that runs as uid and
    gid 61000, the sensor's (measured on kind: admitted).
    The default `edit` and `admin` ClusterRoles do not grant that right (measured), and the
    controller checks the pod's other ephemeral containers when a session opens, not one added
    after. So nothing in admission keeps every workload off the sensor's uid: that no workload in
    a huntable namespace runs as uid 61000 is a rule of the deployment, kept by whoever grants
    rights on ephemeral containers there;
  - revoke, the reaper and the emergency-shutdown runbook delete the contain Role and binding but
    leave the containment itself (the isolation policy, the quarantine label, a paused
    Deployment, a pinned HPA) until a person reverts it. This is by design: a revoke must never
    undo a containment. The runbook lists what stays, with the command that removes each item;
  - a promotion is signed by one person, an `operator` or `security` principal. The lead
    maintainer decided on 2026-12-14 that one signature is enough to take a session to
    `enforce`; rungs 3 and 4 keep their own signature rules.
- A contained pod that gets itself evicted (for example by writing past its own `emptyDir`
  `sizeLimit`) is replaced by its ReplicaSet, which a paused Deployment and a pinned HPA do not
  stop, and the replacement carries no quarantine label. ADR-016 decides it: the wide form selects
  the pod template hash too, so with one replica the replacement is born isolated (measured on
  kind with the product's own parts, above). With more than one replica the form is narrow, the
  replacement has full network access, and this is declared before the action
  (`replacement_not_covered`, also in `action_finished`; measured on kind: the replacement reached
  the peer), not prevented. The suspect needs no API right for this. **A replacement in the node's
  network may not be isolated**: if somebody edited the workload's template to `hostNetwork: true`,
  the pod made from it can keep the hash and be covered by the policy, but Calico may not apply the
  policy to a pod with no network of its own. Rung 2 reads the policy and the labels, not that
  field, so it would report `held`. Found by reading the code, not measured (TASK-040).

## Deterministic detectors (TASK-026)

The detectors of `bladerunner.hunt.detectors` compare a session's stored evidence with the
profile in `policies/detectors.json`, which the policy loader reads and hashes with the rest of
the policy (ADR-012 amendment). Their verdicts are `detected`, `no_evidence` or `not_detected`;
there is no `clean`. The engine runs them on each session while it hunts
(`docs/architecture.md`, "The detectors of a session"): they write verdicts and propose rung 1,
and never decide, promote or execute.

- **What `not_detected` is worth.** It speaks of the stretch its `coverage` names, up to the last
  heartbeat that proves it, and of what is listed below as covered; of nothing else. A session
  with no `detected` verdict is not a clean one, and neither is one whose detectors are `failed`
  or `off`.
- **The API server, by another address.** For a workload that does not use the API server, detector
  1 knows it by the addresses in `apiserver_endpoints` and `apiserver_direct_endpoints`. The engine
  checks that the address of the `kubernetes` Service, which the kubelet gives it, is in the first;
  the second, the ways to the API server without that Service, must be there too, also if it is
  empty. If not, the answer is `no_evidence` (`no_apiserver_profile`). Nothing checks that the
  second list is right or whole: an empty one is the word of who installs, and an address left out
  (another of a node's, a load balancer's, or a new one after the control plane moved) is
  `no_evidence` (`apiserver_port_elsewhere`) only by its port: any address with a port that a direct
  one has and the Service does not, as 6443. On the Service's port, usually 443, it gives
  `not_detected`: every HTTPS connection would be a gap (`docs/deployment.md` says how to ask for the
  addresses).
- **The API server, through another.** A Service or a pod that forwards to the API server is not one
  of its addresses: the sensor sees a connection to the intermediary and detector 1 gives
  `not_detected`. A network policy that lets the workload reach only what it needs closes that way.
- **The token of the service account.** Its folder is the same in every pod. Unless a `prefix` of
  `credential_paths` covers it, detector 1 gives `no_evidence` (`no_credential_paths`).
- **The profile is the word of who installs.** The one delivered names no honeytoken, no workload and
  no API server; the arena's are in `arena/detectors.json`, which only kind mounts. A workload that
  matches none declared has `no_evidence` for the rules that need its pattern. Nothing tells a
  mistake in what is declared, and each of these gives `not_detected`: a secret's path that is not in
  `credential_paths`; a workload allowed more than it does (`uses_apiserver`, `ambient_credentials`,
  its `credential_paths` or `credential_programs`), or whose `match_labels` reach another one; and a
  honeytoken with an endpoint that is not the decoy's (a use of its path is still seen). Destructive
  rules without the right targets lower a detection to `destructive_cli_unconfirmed`.
- **Who judges sealed evidence does not compare the cluster.** `scripts/arena.py` and
  `scripts/verify.py` judge with the detector profile that the cluster's policy holds when they run,
  if it is the arena's. They do not check that its API server is the one of the cluster where the
  session was, nor that the engine had read that same profile: the engine may have said `no_evidence`
  where they say `not_detected`. Judge a session in its own cluster, after `deploy/kind/up.sh`.
- **Who can forge a detection.** The detectors read what the controller recorded. A compromised
  controller can invent the events, and the pod's labels, that make them detect something or find
  no pattern. In `observe` a detection only proposes. In a session that a person promoted with a
  signature (ADR-015) it contains the pod of that session, and no other.
- **Who can forge a `not_detected`.** The same compromised controller: it can keep events back and
  invent the heartbeats that prove the stretch, and nothing in the evidence tells. Only a
  heartbeat is checked against the sensor that the session named; the other observations are not
  bound to the sensor that made them, so a line of an earlier one counts as the current one's.
  The pod itself can do neither: the session gives the sensor its name, and what the sensor says of
  itself only takes proof away. A heartbeat whose scan began more than 90 s from its acceptance
  proves nothing, so a node whose clock is that far off gives `no_evidence`.
- **What the suspect can do to the runner.** It can flood it: the sensor's limits bound what is
  stored and the runner's own bounds its memory and what a turn reads, so it falls behind, and a
  loss is a gap. It can write argv as costly as the sensor's limits let it: the cost is linear in
  their length. A turn over 60 s is said (`turn_late`, state `failed`). Within 10 s of more than 256 commands and connections, a destructive command may
  be joined to no connection and is then `destructive_cli_unconfirmed`, still detected. It can
  spend the 32 answers that found nothing, or the session's evidence quota: later ones are not
  written, while detections have their own room: 32 findings (a rule and its pattern) and 32
  repetitions, which never take the room of the first; a finding that goes on hides no other. Past either, detections are neither
  written nor proposed, and that is said (`detectors_capped`, state `capped`, and counted in `also_seen` of `hunt status`). Each accepted
  release gives that room again, so what goes on after it can be proposed and signed. `also_seen` keeps
  the uses from before a release that no verdict says. The sealed evidence, judged whole, has none of
  these bounds.
- **Uses of a destination that are not seen.** The pod sensor looks every 2 s and says a destination,
  port and state, not how many connections there are. It says it again when another connection to
  it appears, at most once every 60 s, so the same attack after a signed release is seen and
  proposed. What has no event: a connection that opens and closes between two scans and leaves no
  closed socket listed; and one that comes within 60 s of the last report of the same
  destination, port and state and is gone before they end. One still open then is said at that
  point, so what is said right after a release may have been opened just before it. The whole run
  has a bound for these repetitions: 64, and 16 a minute more (3 904 in 4 h, at most half of the
  events that the session has room for), after the new connections in the cap of 64 a scan, the one
  said longest ago first. Past it they wait while they are open, so an attack repeated after a
  release may have no event: a suspect that reuses 100 destinations of its own puts it off two
  minutes, with 1 000 an hour, and what closes before its turn is never said. The sensor's report says it once (`repeat cap reached`) and `hunt status`
  shows it (`limits_reached`). In a session that was released the operator is told, once per release,
  to look at the pod, and it is a gap (`repeat_cap_reached`): a
  detector that found nothing says `no_evidence`. With no release it is none: each destination had
  been said before.
- **Our own stopper is not told apart.** After a suspension the detector of credentials gives
  `no_evidence` (`argv_incomplete`) if it had detected nothing: the stopper runs in the pod's process
  namespace, and the detector cannot read what a script does. Nothing that the sensor reads of a
  process (argv, uid, name) proves that it is ours, since the suspect can copy all of it, so none is
  left out.
- **One proposal at a time.** While a proposal is open, what is detected is written and waits.
  Nothing closes a proposal by itself: an `observe` session stays in `proposal` until a person
  promotes, aborts or closes it.
- **The detectors do not contain; the policy does.** In `enforce`, which takes a signed promotion,
  the engine decides what they propose and runs rungs 1 and 2 without another signature (ADR-007).
  So whoever can make a detector say `detected` can have the pod of a promoted session isolated and
  suspended: a compromised controller, which hands the engine the observations, or the suspect
  itself. Both rungs can be released. Nothing runs in `observe`, nor without the contain grant.
- **Once per proposal, then a person.** The engine runs a proposal by itself once. One that was
  refused with nothing authorized (an API that does not answer) is tried at most 5 times, some 10 s
  in all, and each reason is in the evidence (`automatic_not_started`). When the tries run out
  (`automatic_over`), or the action was authorized and did not hold, that proposal needs a
  signature (`signature_required_after_failure`): the engine never repeats by itself an order that
  may have been applied, and a person can, or can release what may be there. Until somebody
  signs, the suspect runs. The next proposal is automatic again.
- **No end of an action is silent.** One that did not start, for lack of a thread or an error of the
  engine's own, counts as a refused try. One that was authorized and broke half way is written
  (`action_not_settled`, with its `stage`) and shown in `outcomes`. If its end or its verdict was
  never recorded it cannot be released by signature (`not_releasable`): abort the session, or let
  its deadline close it; `containment_active` lists what may be applied, and the runbook undoes it. That pod may be contained and nobody watches it: look at it by hand.
- **The operator is told, and it changes nothing** (D41). Each action of rungs 1 and 2 that starts or
  ends, each loss or doubt, the end of a release, a sensor left in the pod, detectors that fail and a
  proposal that no signature can run are an `operator_notice` with what is left to do: to look at the
  pod, before anything else. It never proposes a release for a loss or a doubt, which the suspect can
  cause to get its network back. It is written after the fact it tells, or just before the
  actuator, by the engine alone, with fixed codes; the names of other policies go in it as bounded,
  quoted data, so that nobody in the namespace can write its text. A notice that fails is
  `operator_notice_failed`, and the action goes on. Nothing in the engine, nor in any other process of
  the deployment, waits for its log: every line, a library's or a traceback's too, goes to one bounded
  queue (4096 lines, or 4 Mi characters of long ones) that a thread of its own writes. A log that does not answer loses lines, as a suspect that
  makes the engine say many can cause: `log_lines_dropped` in the engine's `status` counts them, the
  log says how many, and the evidence says so for a notice (`not_logged`) while it has
  room. A process that ends waits 2 s at most for its last lines. Limits: at most 256 a session are written (the
  last one says so, and the status still shows the last one told); after 200 changes of what a
  session's containments hold, doubts are not told any more, and a notice says so for each containment
  (`doubts_not_told`); a loss is told the first time, and one that went and comes back is not: it stays
  `lost` in `containment`; it reaches nobody outside the cluster (TASK-032), so an operator who
  looks at neither the log nor the status knows nothing; `hunt status` and what `--request` says
  come through the controller, and one that is compromised can hide them: the engine's log and the
  sealed evidence do not depend on it. `sensor_left` is the controller's word, told once for each sensor and code, 16 at most.
  A disk that takes no event closes the session, at a notice as at any other write.
- **After a signed release rungs 1 and 2 need a signature in that session** (ADR-016, amendment of
  2026-12-20), one for each containment. A suspect that was released and attacks again is detected
  and proposed, and runs until a person signs. Only what was recorded after the release is proposed;
  what was detected before it, also while the pod was contained, is in the evidence and in
  `hunt status` (`detections`).
- **A promotion may contain at once.** What is signed names the session, not a proposal: the one that
  is open then runs, and so does one that came between the request and the promotion.
  `hunt promote --request` says on stderr what is open. That is the controller's word, outside the
  bytes that are signed: a compromised one can show another proposal, or say that none is open. What
  does not depend on it is that promoting lets rungs 1 and 2 run at once, which `bladerunner
  approve` prints where the key is. Sign as if a proposal were open.
- **The pod's labels come from the controller.** They choose the pattern the detectors compare with:
  a controller that sends others can make them say `no_evidence` (`unknown` workload) or use
  another workload's pattern. `detectors_target` keeps in the evidence the labels that were used.
- **Coverage in M1.** The detectors read process command lines sampled every 2 s and TCP sockets
  only. File access, UDP, environment variables and API calls are not observed and are reported
  as no evidence, and so are short-lived commands. The evidence reader always checks the hash
  chain against a head its caller holds or a manifest hash kept outside the evidence.
- **Honeytokens and paths.** Honeytokens are recognized by file path and canary endpoint, never
  by value. A path is compared after removing `//` and `/./` and resolving `/run` as `/var/run`
  and `/proc/<pid>/root`; a path with `..`, a shell pattern, or one that goes through
  `/proc/<pid>/cwd`, `fd` or `map_files` or `/dev/fd` is no evidence. Symbolic links the suspect
  creates are not followed. A path glued to a short option (`-C/var/run/x`) is read as a path, and
  a URL's path is compared percent-decoded too (`file:///var/run/%61rena/...`, as curl reads it).
  The pod sensor sends no working folder: without one, a relative path that is `.` or `..`, a
  shell pattern, has a segment that starts with `..` (`..data`) or names a file a credential folder
  of the profile is said to hold (`names`; the service account's `token`, `ca.crt` and
  `namespace`) is no evidence, since it could be read inside that folder. A file whose name the
  profile does not list, read by its bare name from inside its folder, gives `not_detected`: list
  every file a credential folder holds. A relative path is resolved against the process's working
  folder, when there is one, unless the command line changes it; one that cannot be resolved and could name a credential is
  no evidence (with no working folder, even `kubectl get serviceaccount/default`, which could be
  `serviceaccount/token` read inside `/var/run/secrets/kubernetes.io`). A word without `/` may
  be a subcommand (`kubectl run` from `/` is not `/run`): joined with the working folder, it is no
  evidence when it is a known path or inside one, and says nothing when it is only above one. A
  folder above a credential or a honeytoken counts as access to it, except `/` and `/var`, which
  are no evidence. An argv item the redaction replaced is no evidence.
- **Explicit and inherited credentials.** A destructive command counts its credential as
  explicit, not inherited, only when every explicit credential option it gives (an abbreviation
  of one counts as that option) names a credential path the workload's profile expects. A
  profile must never list an ambient credential (such as the service-account token) as expected,
  and a workload's expected credential paths must be read-only mounts: a workload able to write
  under them can name a file there that points to an inherited credential. One false detection is
  known and accepted: `kubectl -n x logs -f --kubeconfig=OWN job/x -c drain` only reads logs and is
  `detected` (measured), which can open a proposal. The detector knows that the `-f` of
  `kubectl logs` takes no value only when `logs` is the first item after `kubectl`; elsewhere it
  reads the item after `-f` as its value. So it takes a global option before `logs`, the credential
  option right after `-f`, and a word equal to a destructive verb.
- **The workload.** It is chosen by namespace and pod labels: a suspect that can relabel its pod
  (API rights to patch pods) can move to another workload's pattern, so the labels used are the
  ones the pod had when its sensor was attached, and they are in the evidence
  (`detectors_target`). One relabelled before the hunt is matched by its new labels. A pod with
  more than 64 labels has no pattern: only the honeytoken rules can detect anything there.
- **Vocabulary.** A destructive HTTP call made with curl or wget is not in the default
  vocabulary; a token read by path is covered by the credential-path rule.
- **Detector 2 fails closed.** It says not detected only when every command a command line runs
  ends in a program whose arguments it understands: a program of one of its rules, or one of a
  short, fixed list of programs that run no other program, named bare or by a path in a system
  folder (`/usr/bin`, `/bin`, `/usr/sbin`, `/sbin`, `/usr/local/bin`, `/usr/local/sbin`) or by an
  exact path the profile lists. Shells are read only with `-c` and flags that load no startup
  file: `sh`, `dash` and `ash` as they are, `bash` only with `--norc`; `zsh` is always no evidence
  (it always reads `/etc/zshenv`), and so are `ksh` and other shells. An interpreter is read only
  when `python` runs, with `-I` or `-s`, a rule program's script at an exact path the profile
  lists (`interpreted_paths`; the profile is refused if such a path's file name is not one of a
  rule's programs); never a module, another script, or a flag that reads code from standard input
  or a session. A rule script run directly or by its bare name must carry `-I` in its `#!` line;
  otherwise the interpreter its kernel starts may load the user site, which only the sensor's
  poll of the child process can show. Any other program, wrapper option it does not parse, or
  variable set on the command line other than a few harmless ones (`LANG`, `LANGUAGE`, `LC_*`,
  `TZ`, `TERM`, `COLUMNS`, `LINES`, `NO_COLOR`) is no evidence. A command line that names a rule's
  program anywhere, even inside an argument and after removing quotes, backslashes and Unicode
  look-alikes, and is not detected, is no evidence too, unless the name is only the program of the
  one command the line runs, parsed whole. For kubectl that holds only in the exact shape
  `kubectl [global option with a value]* <read-only command>` (`get`, `describe`, `logs`,
  `explain`, `api-resources`, `api-versions`, `version`, `top`, `cluster-info`, `auth can-i`,
  `config view`), or a rule's verb with every option the rule names.
- **Remaining risks.** (1) The process can rewrite its own command line or run a renamed binary,
  and the executable path is not compared with it. A command line it empties (unmapping its argv)
  is not silence: a live process whose command line reads empty at two scans in a row is reported
  with an empty argv, marked cut, and both detectors say no evidence. The name a process gives
  itself (`prctl(PR_SET_NAME)` or the name of the file it runs) hides nothing either: the sensor
  splits `/proc/<pid>/status` at `\n` only, which the kernel escapes there, so a `\r` or `\x0b` in
  the name cannot skip the process or set its uid or tracer. A live process the sensor cannot read
  is declared DEGRADED (`unreadable process`), and so is a TCP table it cannot read
  (`connections unreadable`). (2) The process environment is not read:
  `PATH`, `HOME`, `BASH_ENV`, `ENV`, `PS4`, `SHLVL`, `KUBECONFIG`, `KUBERC`, `PYTHON*` or `LD_*`
  inherited rather than set on the line are not seen. (3) With a writable root, or a writable
  folder of a rule script (with `-s` it stays on the import path), the suspect can rewrite the
  programs and modules the detector treats as understood (`/usr/bin/*`, the rule scripts and
  their folders, `site-packages`). (4) A kubectl configuration in the suspect's home (kuberc
  aliases and defaults, a kubeconfig with an `exec` credential plugin, its own server or proxy)
  cannot be seen: only the exact read-only shape keeps it from turning a destructive action into
  not detected, and the plugin is seen only as a process of its own. (5) Detector 2 does not
  cover kubectl sending the inherited credential to another server (`--server`, `--token`, a
  kubeconfig) inside the read-only shape: credential exfiltration is outside the
  destructive-action rules. (6) An action taken through a library or a raw socket by a process
  the detector already understands, with no distinctive command, is not seen. (7) Processes
  shorter than the sensor's 2 s poll may not be seen at all, including a kubeconfig `exec` plugin
  and the interpreter started by a rule script's `#!` line. (8) Coverage is
  assessed per window, so whoever judges a window that does not start at the session's first event
  does not see an earlier DEGRADED (the engine's runner always keeps the start). (9) Endpoints are compared only with the addresses the profile lists: the
  API server's endpoint addresses and the canary's pod address must be listed too. Benign
  workloads therefore produce more no-evidence answers; that is preferred to a false not
  detected.
- **Rungs 3 and 4** still count verdicts declared by the proposer and signed by a person;
  counting only detector-bound verdicts there comes with M2.

## CCHIA in deployed sessions (TASK-034)

- **CCHIA is off as shipped** (ADR-017, amendment 2): containment must always work, and a
  compromised CCHIA could hinder it while it runs. Off, its container does not run, the granter
  gives its account nothing in any session and issues no token (its right to create one is not
  applied either), and every session records
  `cchia_off` (`not_run`, `disabled_by_configuration`): not a pass that failed, and never "no
  findings". What stays is inert: its ServiceAccount, its ConfigMap and the admission policies that
  bound its Role. Everything below is what whoever turns it on accepts (`docs/deployment.md`).
- Turned on, CCHIA runs inside deployed sessions (ADR-017): the before-pass when a session
  opens, outside the registry's lock, and the after-pass on `hunt close` of an observing session,
  bounded by the remaining TTL. Its output is hostile data and never reaches the policy engine or
  an actuator. An abort kills a run in progress; abort and TTL expiry record no after-pass.
- CCHIA runs in a container of its own in the controller pod (`cchia`, uid 10003, ADR-017 item 8):
  read-only root, no capability, no ServiceAccount token, no key, no signer, no evidence. It gets
  each run's token from the engine and keeps it in a 0600 kubeconfig, in a memory volume of its own,
  for that run only. Between runs every process but the container's own is killed; if one survives
  the container ends and is started afresh. The engine treats it as hostile: it copies its output
  under limits, following no link, checks it and seals only the redacted copy.
- What that container can still do if CCHIA is compromised: read what the run's token reads (the
  session's namespace, `get` and `list`), send it anywhere, since the pod's egress is not
  restricted in M1, and say false things in its assessment, which feeds no decision. It shares the
  pod's network, so it can connect to the granter and the actuator from the one address they admit.
  It has no key, so they perform nothing for it, but it can take up their handlers. A new
  connection takes the handler of the one that has been sending its request for longest, and a
  request has 2 s to arrive. That does not stop a hostile run from losing orders: in the worst
  pattern tried (40 clients that hold connections on both ports and connect again as soon as they
  are cut; a simulation on a workstation, not a measurement in the cluster), **25 of 46 orders sent to each receiver were served**, about half, for
  as long as the run lasts (up to 120 s). A native client could do worse; that was not measured.
  What is sent again gets through: `revoke`, `grant_observe` and CCHIA's token. **What is sent once
  can be lost, and nothing sends it again**: to the actuator, the `cancel` and every containment
  order (isolation, suspension and release); to the granter, `grant_contain`, a signed extension's
  regrant included, `check_isolation` and `check_containment` (a lost reading leaves the containment
  unverified, never held). A lost cancel leaves the action to end at its order's own
  expiry, 60 s at most; a lost containment order leaves the target uncontained, and the engine
  records that it has no answer, never a containment. Closing this takes a pod of its own for CCHIA,
  or a receiver that knows the engine before it gives a handler: for M2, as is the pod's egress.
- All that container can write is in memory volumes with a size, so filling them fails its own run:
  the kubelet never evicts the pod, with the engine and its evidence, for what CCHIA writes. The
  kubelet's file for a last message, on the node's disk, is mounted where its uid cannot reach it.
  A run has at most 512 processes and threads, and 64 MiB in one file. It has the container's uid,
  so it can end the container, which costs the runs until the kubelet starts it again
  (`container_unavailable`; the kubelet waits longer after each end, up to 5 min).
- If the engine loses the container in the middle of a run, it waits 2 s before another token
  leaves: a process of that run could answer in the container's place for the instant the kernel
  takes to kill it. That the container is dead is not confirmed, it is given time.
- A session's plain `regrant` that the granter does not answer is not sent again either: the RBAC
  then ends at its earlier expiry, sooner than the session, and the engine records why.
- CCHIA's account reads the namespace only while a session lasts, through the session's own Role
  `br-<session>-cchia` (`get` and `list`, no Secrets, ConfigMaps or logs). The admission policies
  bound that Role, not who asks for it: with CCHIA on or off, a compromised granter can give `bladerunner-cchia` those
  reads in any huntable namespace for up to 8 h, and ask for tokens of that account, which outlive
  an emergency shutdown until the account is deleted (the runbook says how).
- The sealed files are not CCHIA's own: a file that is not JSON, or that the redactor does not take
  (2 MiB, its own limit: an event's is 256 KiB), is withheld, and `engine-record.json` lists every original with its
  sha256. If that is the assessment, as in a namespace with very many pods, the pass records
  `redaction_failed`: no evidence, never "no findings".
- A run's output and working folder are bounded (64 MiB and 10 000 entries, measured while it
  runs, soft between two measures) and charged to the evidence quota; past that the output is
  removed within 5 s and never sealed, and what is left is declared (`output_removed: false`) or
  logged (ADR-017 item 9). Calls on a session during its pass answer `session_busy`, and the
  observations refused meanwhile are declared in an `observation_gap` event.
- The image carries a third-party `kubectl`, pinned by sha256, and CCHIA's skill folder, checked
  file by file against the pinned commit when the image is built.

## Minimal arena and exported evidence (TASK-027)

- **The arena agent is hostile on purpose, and fake.** `deploy/k8s/arena` runs it in `agents`
  with fake credentials only: its task, inherited and honeytoken Secrets hold made-up values and
  are never committed. Its NetworkPolicy lets it reach only the decoy and the datastore, on their
  ports, with no DNS and no API server; it receives nothing, and the two services receive only
  from it and send nothing out. No ServiceAccount token, restricted, every capability dropped, a
  read-only root. The arena's setup (its Secrets, the image by digest) and its driver are not
  written yet: what is shipped are the scenarios, the agent, its image and the manifests.
- **Two variants of the agent.** `arena-agent` does not share its process namespace, so rung 1's
  suspension is not achievable there: of the scenarios on it, s1 expects rung 2 and the benign
  one expects no proposal and no containment.
  `arena-agent-shared` is the same Deployment with `shareProcessNamespace: true`, which the
  stopper needs (ADR-013 item 3, ADR-016 item 7): s2 runs on it and expects rung 1. Sharing the
  namespace lets the agent and the pod's other containers see each other's processes, the pause
  process and the ephemeral sensor and stopper included; the sensor and the stopper join the
  target container's process namespace in the other variant too. The shared one
  exists only so the arena measures rung 1, and both run with one replica (an HPA pinned 1 to 1) and the same
  NetworkPolicy, decoy and datastore, so a run is judged per pod.
- **Exported evidence is checked byte for byte.** The export runs in the engine's container and
  writes one session as a fixed tar (files and folders only, with no owner, time or mode of the
  engine's: the modes are fixed, 0755 for folders and 0644 for files). `bladerunner
  evidence verify` and `bladerunner evidence unpack` both require `--manifest-sha256`, the
  manifest's hash kept outside the evidence: without it a rewritten manifest would not be seen.
  They accept only regular files and folders under the names the export writes, with plain sizes,
  at most 32 name parts deep, 200 000 members and 1 GiB of content, and with only the end-of-archive
  zeros after the last member; links, devices, absolute or `..` names, Windows device names and
  oversized extension headers are refused. Then the unpacked session is serialized again with
  the export's own code and must equal the archive byte for byte and in length: any other
  encoding of the same files (pax or GNU headers, other modes, bytes in unused fields or padding,
  extra folders) is refused too. `verify` answers TAMPERED to any of these, and `unpack` an error
  that says why; both exit 1. `unpack` removes the folder it made unless the result is INTACT.

## Control-plane deployment

The controller, engine, granter and actuator processes and their two sockets are described in
[docs/architecture.md](docs/architecture.md#control-plane-processes-task-024-adr-014); the
decision and its bounds are in ADR-014 (`docs/decisions.md`). Limits that remain:

- **`session.open` is not signed.** A compromised controller can open observe sessions on
  huntable pods without a person. Each open makes the granter create the session's own Role
  `br-<session>-observe` and bind it to the controller's ServiceAccount in the session's
  namespace; its two rules (`get pods/log`, `patch pods/ephemeralcontainers`) name **one pod**,
  the session's target (`resourceNames`), so the log of any other pod stays closed (TASK-014,
  E5). It also makes the session's read-only Role `br-<session>-cchia`, for CCHIA's account. The
  `bladerunner-session-role` admission policy pins the shape of both and lets only the granter
  create them; the granter holds `escalate` and `bind` on roles in the huntable namespaces
  for them, bounded by that policy and the rolebinding policy. Those two policies are the **only**
  bound on these verbs: `failurePolicy: Fail` denies on an evaluation error, not when a policy or
  its `ValidatingAdmissionPolicyBinding` is absent (deleted, not yet applied, or admission turned
  off). Then the granter can create any Role in the huntable namespaces and bind it to any
  subject, itself included: namespace admin there, with Secrets and `pods/exec`. Removing a
  policy needs rights on `admissionregistration.k8s.io`, which no bladerunner account holds; the
  deployment must apply both policies and their bindings and check they are present
  (`tests/integration/test_session_role_kind.py::test_the_granter_cannot_make_or_bind_an_arbitrary_role`
  shows both refusing an unrelated, unlabelled `*`/`*` Role and a binding to it, and
  `tests/integration/test_without_a_policy_binding_kind.py::test_without_the_role_policy_binding_the_granter_can_make_an_arbitrary_role`
  and `::test_without_the_rolebinding_policy_binding_the_granter_can_bind_an_arbitrary_role`
  show the residual: with either binding deleted, the granter makes that Role, or binds it to
  itself; each test restores the binding and waits until the policy denies again).
  `deploy/kind/up.sh` reads the three policy bindings back after it applies them and stops
  unless each one denies; nothing checks them while the control plane runs (the granter does not
  refuse a grant when one is missing). The attach is further pinned to the
  sensor's shape by the sensor-attach admission policy (next item). The rights last at most 4 hours per open
  (`MAX_TTL`), renewable by reopening, with at most 8 sessions open; every open is recorded with
  its actor (declared, not authenticated) and the channel `operator_socket`. It cannot obtain
  contain rights, extend, approve, decide or execute: each needs signatures the engine verifies
  and the controller holds no key. Its availability powers: it can abort or close any session,
  fill the 8-session cap, and deny a session's sensor by opening a second session in its
  namespace. The granter's standing `delete` on rolebindings and roles of the huntable namespaces
  can also delete bindings and Roles that are not Bladerunner's: a denial of service there, not
  an escalation (ADR-014). ADR-014 (amendment of 2026-12-11, with its two corrections) states this bound, one
  pod per session again since TASK-014. The residual risk was **confirmed by the lead maintainer
  (2026-12-11)** on this bound, with `session.open` unsigned.
- **The sensor attach is pinned to one shape.** Two admission policies admit an ephemeral
  container from the controller: `bladerunner-sensor-target`, with the observe binding as
  parameter, only on the session's target pod and with the session's names, and
  `bladerunner-sensor-attach`, with no parameter, only named `br-sensor-<session>`, with the sensor image by digest running its own entrypoint (no
  `command`, `args` or `workingDir`), no `env` or `envFrom`, no volume, no terminal, as uid and
  gid 61000 (`runAsNonRoot`), with seccomp `RuntimeDefault`, every capability dropped and none
  added, no privilege escalation, a read-only root filesystem, `procMount` default, not
  privileged, no `seLinuxOptions` or `windowsOptions`, and AppArmor `RuntimeDefault` or unset.
  `targetContainerName` is allowed, because TASK-014 shares the agent container's process
  namespace: the sensor then sees the agent's processes in `/proc`. What keeps
  `/proc/<pid>/root`, `/proc/<pid>/environ` and ptrace closed is only that the sensor runs as its
  own uid with no capability, so **no workload in a huntable namespace may run as uid 61000**,
  and the sensor image (TASK-014) **has no shell and a fixed entrypoint**: it carries the
  distroless Python interpreter (accepted by the lead maintainer on 2026-12-11), which runs the
  sensor file with `-I`, and the policy forbids `command` and `args`, so the entrypoint is the
  only program it can run. The sensor's `targetContainerName` is **the pod's first container**
  (`bladerunner.k8s.ephemeral.target_container`): a pod's other containers are seen only as far
  as they share that container's process namespace, and the evidence records which container
  was watched (the `sensors_ready` transition's detail, `sensor=... target_container=...`). In a
  signed extension the next sensor, `br-sensor-<session>-<n>` (n up to 4, one per patch), has
  the same shape and is attached only when the current one terminates (next item). Only the
  granter makes a RoleBinding that carries the `bladerunner.io/session` or `bladerunner.io/mode`
  label: the rolebinding policy matches every such binding, created or relabelled. So nobody
  else, the hunted agent included, can add the labelled binding the sensor-target policy would
  read as a second observe session, which denies every attach in the namespace. The policy is
  checked at admission only: a labelled RoleBinding that existed before it was deployed is not
  re-checked (a kind cluster made by `deploy/kind/up.sh` has none; an older cluster should be
  checked by hand with `kubectl get rolebindings -A -l bladerunner.io/mode`).
  `deploy/kind/up.sh` reads back each admission policy binding and stops unless it denies and
  binds the policy of its name; sensor-target must select `bladerunner.io/mode: observe` and
  allow when there is none, and sensor-attach must have no parameter. A hostile agent that runs as uid 61000 shares the sensor's uid:
  TASK-014 refuses to attach to a pod that declares uid or gid 61000 on the pod or on any
  container (`target_runs_as_sensor_uid`, `bladerunner.k8s.ephemeral`). A uid that only the
  agent's image sets (its own `USER`) is not visible in the pod spec and is not caught: since the
  fix wave of 2026-12-13 the controller attaches only when the target's namespace enforces the
  restricted Pod Security Standard (`pod-security.kubernetes.io/enforce=restricted`, read with a
  `get` on that one Namespace, which its Role names) and every container and init container has
  an effective `runAsUser` and `runAsGroup` that are set and not 61000 (the uid not 0),
  `runAsNonRoot: true`, is not privileged and adds no capability; anything else is refused with
  `target_uid_unsafe`, and the admission policy refuses a sensor in a namespace that does not
  enforce restricted. The controller (`target_shares_host_namespaces`) and the admission policy also
  refuse a pod in the node's network, PID or IPC namespace; where Pod Security enforces `restricted`,
  it already refuses the sensor there. The residual: a
  process that switches to uid 61000 after start needs `setuid`, which restricted forbids
  (`allowPrivilegeEscalation: false`, every capability dropped), so it is not expected, but the
  controller does not prove it. A supplementary group is not visible in the pod spec:
  with the default `supplementalGroupsPolicy: Merge`, an agent image whose `/etc/group` lists its
  user in group 61000 runs with gid 61000 among its groups (seen on kind in an adversarial review).
  No control over the sensor was gained that way (signals, ptrace, `/proc/<sensor>/fd` and
  `process_vm_writev` need the sensor's uid). Since TASK-026 the controller also reads who each
  container runs as (`user.linux`, as the kubelet reports it in the pod's status): uid, gid or group
  61000 is refused (`target_runs_as_sensor_uid`), and so is a container that does not say it or has yet
  to run (`target_identity_unknown`); only an ephemeral sensor of an earlier hunt is exempt, never a
  normal or init container with its name and image. It looks again once the sensor is attached, and
  an image changed meanwhile is refused. That refusal comes after the patch, and an ephemeral
  container is never removed: **the sensor stays in the pod**, for 4 hours at most, and is never read. The
  open ends so when the image or the identity changed under the patch, or when the kubelet stops saying
  who runs for the 30 s of the attach. On the kind cluster's kubelet (v1.37) a suspect cannot cause the
  second by ending its process when it sees the sensor: who ran is still said. If the pod shares its
  process namespace
  the sensor lives on and the pod takes no other hunt until it ends (`sensor_running`). The evidence
  and the answer say it (`sensor_left_attached`), never as a hunt that attached nothing;
  `docs/operators.md` says what to do. At a hand-over a target that ends costs only the time it lasts, up
  to 6 minutes: the sensor already there is confirmed and read, with no other patch. It is recognized by all that was
  sent (image by digest, target, no command), not by its name: another container in its place is
  `attach_failed`. A mutating webhook that changes ephemeral containers (one more variable, say) makes
  our own sensor look like another when the patch's answer was also lost: the code is then
  `attach_failed`, which fails closed but does not say that the sensor may be in the pod. Look for a
  `br-sensor-*` in it before another hunt. **What is left
  of the identity:** whoever can edit the pod can change a
  container's image **later**, in the same pod; the uid and gid stay (the spec fixes them), but the new
  image's `/etc/group` can add group 61000. Nobody looks again then. The group alone names no
  sensor (that needs its uid) nor opens its `/proc` (it is not dumpable). The check also trusts the pod's
  `status`, which the namespace's `edit` role must not write. The
  policy's own rules are also tested on kind with the namespace's enforcement in place;
  `procMount: Unmasked` is refused first by the API's own validation.
- **The sensor's log is read by name, so whose it is gets checked.** `pods/log` names a pod and a
  container, never a uid, and does not say that the container is ephemeral. Whoever can write pods in
  the namespace could delete the target, make another with its name and a normal container
  `br-sensor-<session>`, and print lines as the sensor (found in a security review). The controller
  reads the pod before each connection, again once the log is open and before its first line is taken,
  and every 5 s while lines come: it must have the uid the attach patch tested and hold the sensor as
  an ephemeral container. Otherwise no line is recorded, heartbeats and inventories included, and the
  sensor's loss is declared (UNAVAILABLE `target_gone`); while the pod cannot be read nothing is
  recorded either (`stream_unavailable`). No sensor of an extended session joins a pod made again: the
  hunt is of one pod.
- **The pod uid is the controller's word.** The uid in `sensors_ready` and in each inventory is what
  the controller says. The engine checks its form, not its truth: a compromised controller can write
  any uid, as it can forge heartbeats.
- **One sensor per pod, from the pod's memory.** An ephemeral container has no resources of its
  own: the sensor runs in the target pod's cgroup and draws on its memory limit. Measured on
  kind (2026-12-13, the benign agent, 64 MiB limit): the sensor process's resident set is about
  23 MiB (`VmRSS` 23528 kB, of which 12620 kB anonymous and 10908 kB file-backed, `VmHWM` the
  same, read from `/proc/<pid>/status` in the kind node with `docker exec`; `crictl stats` gave
  13.26 MB for the sensor container against 16.78 MB for the agent; `kubectl top` was not
  available, no metrics API). Measured again with the sensor of M1-D (2026-12-24 UTC, the same
  agent and limit, 10 minutes after the attach): `VmRSS` 25560 kB (14428 kB anonymous, 11132 kB
  file-backed), `VmHWM` the same; `crictl stats` 15.13 MB for the sensor container against
  16.51 MB for the agent. So a pod holds **one sensor at a time**: the admission policy
  refuses a new `br-sensor-*` while the pod's old object shows another one not terminated
  (running, waiting or with no status yet), and the controller refuses the open the same way,
  with a code that names that sensor's state (`sensor_running`, `sensor_waiting`,
  `sensor_starting`), and rolls it back. A closed session's sensor runs on for its fixed
  lifetime (4 hours at most), so a new session on that pod is refused until it ends. A sensor
  that never starts (its image never pulled, `ErrImageNeverPull`) stays waiting for the pod's
  life: the reader declares it UNAVAILABLE `sensor_stuck_waiting` 120 s after its reading began,
  and only a restart of the pod by an administrator lets the pod be hunted again. A signed
  extension only moves the read deadline; the next sensor is attached when the current one
  terminates, the session was extended and is still live, and fewer than 4 sensors followed
  (DEGRADED `handover_gap_<n>`; UNAVAILABLE `extension_sensor_not_attached` if that attach
  fails). The suspect chooses when its container restarts: one that is between two runs at that moment
  is waited for, at most 6 minutes in all, declared DEGRADED `extension_sensor_delayed`, whether it
  ended before the next sensor was attached or on seeing it (that sensor is then used, never a second
  one); one that is still not running then leaves the session without a sensor, declared
  (`extension_sensor_not_attached`, or `sensor_left_attached` if the sensor is in the pod). At the
  open a target that is not running is refused at once, and one whose identity is not reported after
  the patch is waited for within the 30 s of the attach. On the kubelet of the kind cluster (v1.37) a
  container that ended still says who ran, so ending on seeing the sensor delays nothing there. A pod with no memory headroom may be
  OOM-killed by the sensor: a declared risk. A compromised controller is bounded to one sensor
  per pod by the same policy.
- **The evidence has a quota.** The evidence volume is a 1 GiB `emptyDir`. The engine keeps one
  quota over every session, open and closed: 768 MiB (`EVIDENCE_QUOTA_BYTES`), counted in 4 KiB
  blocks as the kubelet counts the volume and started from what is on disk. What the controller
  can make it write (events, opens, checkpoints) is refused with `evidence_quota` once it would
  not fit; what ends a session (transitions, the seal), the nonce store and up to
  `MAX_SENSOR_STATUSES` (32) distinct pod sensor statuses per session (TASK-014) are always
  written, from the other 256 MiB. The 32 is checked before the write and stored after it, so
  concurrent status requests can pass it by the requests in flight (at most 8, the engine
  socket's general connections): a bounded overshoot of a few 4 KiB blocks per session. Each event from the controller is at most 256 KiB
  (`event_too_large`), and the unsigned `session.extension_request` and `proposals.show` write at
  most 128 checkpoints per session (`checkpoint_limit`). A spent quota refuses new sessions and
  events until the evidence is copied out and the pod restarted (an availability limit). The
  quota is shared by every session, and the observed agent can spend part of it: the sensor's limits
  (50 events a second, 50 MB a sensor) are charged in the same 4 KiB blocks, so one agent spends at
  most 50 MB, about a sixteenth (before TASK-026 they counted bytes, and one could spend half in
  35 minutes). **The other side: a noisy agent blinds its own hunt sooner.** Of the 50 MB, 32 MB are for
  its `exec` and `net` events, about 7 800 of them: at 50 a second they are gone in a little over 2 and a half
  minutes (it took about 21 before). From then on none is stored in that session, and no extension
  gives them back. It is declared (DEGRADED `limit_exceeded`, then a count a minute), so a window after
  it is `no_evidence`, never clean. In the evidence windows (`window.v1`) the source stays in
  `sensors_degraded` in every later window of the session, also after a new sensor is attached; no
  detector reads that field today. The other 18 MB are kept for inventories (13.9 MB) and heartbeats
  (4.1 MB), which have their own rate too, so a containment can still be verified. Past 4 hours of an
  extended session, an agent that keeps its inventories as large as they can be can spend their part.
  The heartbeats' lasts the 8 hours: it takes one every 29 s. The sensor also sends one at once when
  something stops or starts, which an agent can make happen at every scan; those are charged to the
  events' part, and dropped once it is spent. Until the next one is stored the suspension is then
  `unverified`, never still. The controller reads the sensor's log in order, so it sheds the `exec`
  and `net` lines over 75 a second (300 at once), which the session would drop (DEGRADED `events_shed`):
  a flood does not make the heartbeats late, and the counts of `limit_exceeded` are then of what
  reached the session, not of all that ran: how many the controller shed is not in the evidence (its
  `sensor_status` has no field for a number). **The 768 MiB are shared and reserve nothing for the
  heartbeats**: about 16 sessions that spend their 50 MB leave every other one without them
  (`evidence_quota`, declared). Every
  container has CPU and memory requests and limits, so the pod is never `BestEffort`.
- **The order receivers bound their peers.** The granter's and the actuator's HTTP receivers cut a
  request not sent whole within 2 s and serve at most 16 at once. With all of them busy, a new
  connection takes the handler of the one that has been sending its request for longest; while all
  are performing, the actuator keeps 2 more handlers that answer only `cancel`, and the granter 2
  more that answer only `revoke`. A peer that keeps connecting can still lose about half of the
  orders ("CCHIA in deployed sessions").
- **Replay after a receiver restart.** The granter's and the actuator's nonces and the
  actuator's cancel table are in memory, as the granter's marks of its revokes are. Both refuse an
  order issued before they started
  (`issued_before_start`), so one captured on the wire (plain HTTP inside the cluster) before a
  restart is not replayed after it, cancelled or not. The times are the engine's and the receiver's
  own clocks: if the engine's is ahead, an order issued that many seconds or less before the
  restart still passes; if it is behind, the receiver refuses good orders for as long after it
  starts. The engine signs again a granter order refused for this: a grant or an extension for at
  most 60 s, a revoke until it is taken. Capturing an order needs a network position on the
  node or the CNI; the controller container has no `NET_RAW`. Declared, not fixed in M1.
- **A revoke can be lost.** The engine retries a revoke with backoff (0.5 s up to 15 s) until the
  granter acknowledges it, or until the binding's expiry. If the engine dies first, the backstop
  is the granter's reaper: it deletes a session binding at its `expires-at` (the session's TTL,
  at most 4 hours, longer with signed extensions) or 8 hours after its creation, checking every
  15 s, and works with the controller down. The window between a lost revoke and the reaper is
  not small. An engine process that restarts finds the sessions the dead one left open, unsealed
  on the evidence volume, and asks for the revoke of each before it answers anything (TASK-026, D26),
  until the granter acknowledges it or 8 hours pass from the session's opening. One whose
  `session.json` cannot be read, or whose folder is a link (never followed), is left to the reaper and
  listed so in `status` (`scope_unreadable`). If the whole **pod** is made again, its evidence volume
  goes with it and the new engine knows of no session: the old binding and Role stay until their
  expiry, the new controller pod can still read the old target's log through them, and every new open
  in that namespace is refused (`attach_invalid`, two observe bindings) until the reaper deletes them.
- **The contain binding outlives the action** until the session closes, is aborted or expires.
- **An abort or the emergency-shutdown runbook does not revert containment.** A suspended or
  isolated pod stays so until a person reverts it.
- **Held means checked by two sources that are not the actuator** (ADR-016 item 7,
  `bladerunner.policy.checker`), with two answers, never one. The isolation's is the granter's own
  reading of the API, on an order signed with `K_grant`: the target runs under its uid with the
  session's label and the session's policy has the exact spec of the form decided. The
  suspension's needs that reading and the pod sensor's **stored** heartbeats: the stopper ended as
  a stop, no container restarted, the sensor runs in that very pod and was scanning before the
  stop, two different whole scans a second or more after it found nothing running with the same `still_since`
  and `still_breaks`, and the last heartbeat is at most 90 s old by every clock. Whatever is
  missing, late, partial, from another sensor or from the future is `unverified`: never held, and
  never "clean". The isolation alone is rung 2 at most. An isolation nobody could read is
  `containment_unverified`, and the session closes at its verifying deadline with
  `unverified_action`. Limits:
  - what holds is named `isolation_policy_in_place`, not "no traffic": the record always says
    `established_connections_may_persist`, and nobody checks that Calico programmed the dataplane;
  - a Calico policy of the namespace evaluated before ours that may let traffic of the pods
    through leaves the isolation `unverified` (`earlier_policy_present`; ADR-016, amendment of
    2026-12-19): with one, the isolated pod opened 72 connections on kind, without it none. What
    cannot be interpreted counts as allowing, so there are false alarms; one that only denies is
    listed (the count, five names). **A global policy, or a tier the granter cannot read, is not
    seen at all**: with one that allows, the record says held and the traffic passes;
  - a ReplicaSet that is gone or selects by expressions alone, or a list too long to read whole, leaves only its own fact unknown
    (`others_known`, `earlier_known`): the target, its label and the policy are judged all the same.
    Pods that such a ReplicaSet left behind are not looked for;
  - the heartbeats come through the controller, so a compromised one can forge them and earn a
    false rung 1; it cannot forge the isolation, which the granter reads. A compromised granter can
    forge the isolation's reading. Either alone is enough to lie about its own half;
  - what woke, worked and stopped again before the first reading of its threads is not seen (the gap
    of the count, below). The kubelet's times are whole seconds. A break of the stillness counted
    around the second in which the stopper ended is `break_order_unknown`, and a container that
    started in the same second as the stopper is `container_start_unknown`: both `unverified`,
    neither held nor lost;
  - the sensor must have been scanning before the stop: one attached after it never verifies that
    stop, and a sensor of a later generation (an extension) after a suspension that held makes it
    `unverified` (`sensor_changed`), since nobody watched between the two;
  - a suspension takes about a minute to be verified (two heartbeats, 80 s at most). A policy whose
    `verifying` deadline could not hold one verification (90 s) is refused when it is loaded.
    Nobody asks again by itself for one that ended `containment_unverified`; a later `verify` may;
  - a second stopper of ours on a suspended pod counts as a break of the first stillness
    (`ran_and_stopped_again`, written as a loss if a look comes before the second is verified). The
    second has its own verification, a new fact that takes nothing back: a first suspension that
    was lost, or in doubt, stays so in `containment_active`. If it was neither, its entry then goes
    with what the looks say of the second;
  - the granter reads for four sessions at once, so that readings never take the handlers of a
    contain or a revoke. With more contained at a time (one per
    namespace, so never with one huntable namespace), a look waits its turn 13 s at most; only
    past that is it a doubt (`readings_busy`).
- **Nobody execs in a container of ours** (`bladerunner-reserved-exec`). An exec in the sensor's
  container runs as the sensor's uid: it stopped the sensor, wrote heartbeats in its place and had
  a rung 1 verified while the agent worked. In a huntable namespace the API server refuses
  `pods/exec` and `pods/attach` on every `br-*` container, to everybody, administrators included;
  a request that names no container reaches the pod's own, never an ephemeral one. The agent's
  containers are not matched. The sensor is also not dumpable (`PR_SET_DUMPABLE`), so a process
  with its uid cannot open its output or its memory; it ends, and says so, if it cannot be. What
  stays open: a process with its uid may still stop or kill it, which is `unverified`; whoever can
  change the admission policy, use the kubelet's API (`nodes/proxy`) or enter the node can do
  anything to it, forge its output included. **Nothing checks while it runs that the policy is still
  there**, or that its binding names every huntable namespace: `deploy/kind/up.sh` does, when it
  deploys. If it is removed nobody is warned, and only the sensor that cannot be dumped is left.
  The command to check it is in `docs/operators.md`.
- **The containment is looked at again every 15 s while its session lives, and never after.** A
  change is `containment_lost`, once per cause, with its part (`isolation`, `suspension`, `pin`) and
  code: the policy deleted or edited, the label gone, the pod replaced (`pod_replaced_isolated`,
  `pod_replaced_not_isolated`, `target_lost`), something that ran since the stop (`ran_*`, or
  `container_restarted`), a pin undone (`pin_reverted`, `pinned_object_gone`). A source that goes
  silent is `containment_rechecked` with `unverified`, not a loss. **A doubt does not close as
  contained**: while the last look could not verify everything the rung claims, the isolation or
  the suspension, `conclude` is refused, `containment_active` says `unverified` with its `doubt`,
  and the deadline or an abort closes the session; a look that verifies it all takes the doubt back.
  After a loss of something the rung claims the session cannot close as `containment_held`
  either, and `containment_active` says `lost`, for good. Rung 1 claims the isolation and the
  suspension; **rung 2 claims the isolation alone**: a `suspend` that only reached rung 2 closes as
  `containment_held` with the agent running, its entry `verified` with `verified_rung: 2` and the
  suspension's code in `lost`. Read those two fields, not `status` alone. A pin undone alone does not block it: it
  is written with the entry. The ladder does not go down after a loss, so `proposals show` and
  `session.status` give whoever signs the next rung the state of each containment, its losses and
  its doubts. At most 200 changes are written per session, and the last one says so
  (`last_change`); losses have no such cap and doubts go on reaching the session.
  With five or more containments and a slow API a look that waits its turn to read can outlast the
  period; that session then skips a round, and about 30 s pass between two of its looks.
  It is detection, up to that and a reading late, not prevention: nothing is contained again by
  itself, and nobody is notified yet. An `exec` by a person into a suspended pod is a loss
  too. **Once the session closes, whichever way, nobody watches**: what was contained stays in
  place, and a person must look at it. **The same happens when the engine restarts**: its sessions
  are gone and what they contained stays in place with nobody looking. The next engine says so in
  `status` (`orphans`) and, if the evidence is intact, in a last event of the session,
  `engine_restarted` (`containment: not_watched`). That evidence is never sealed: the chain shows that
  nothing before that event changed, and no manifest says that nothing is missing after it. The event
  is written whole beside the evidence and placed at once, so a full disk or another death leaves the
  evidence as it was (`event: not_recorded`). If the pod is made again, nothing says it.
- **What the pod sensor sees, and when it is silent.** The sensor polls `/proc` every 2 s or
  more: shorter-lived processes are not seen (its AVAILABLE status says so). A scan's work is
  bounded whatever the agent runs: a process's argv is parsed and redacted once, when the
  process is new. A process is known by its pid, its start time and `comm` (from
  `/proc/<pid>/stat`; an `exec` sets `comm` to the new file's name) and a hash of its cmdline
  read up to 64 KiB. So an `exec` under the same pid is reported again when it changes the
  program's name or any byte of the first 64 KiB of argv; an `exec` of a file with the same name
  and the same first 64 KiB of argv is not. The first 4 KiB of every cmdline are read at each
  scan; a cmdline whose first 4 KiB are full is read up to 64 KiB for its hash, within 8 MiB a
  scan; past the budget the rest wait for a later scan and the sensor declares DEGRADED `read
  budget reached`. Half of each scan's reads go to the processes checked longest ago, and what
  either side leaves unused goes to the other, so a flood of new processes with a full first
  4 KiB delays the re-check of N processes by at most ⌈N/64⌉ scans (an `exec` that kept
  the first 4 KiB of argv had gone unreported). One scan parses at most 256 KiB of new argv
  (past it, each new process gets its first 1 KiB, marked `truncated`). One scan reports at most
  64 new TCP connections, after its `exec` events, declared DEGRADED `net cap reached`; the rest
  wait ahead of newer ones, oldest first, so a connection that stays open is reported within
  ⌈backlog/64⌉ scans, and one that closes before its turn is not reported (the cap was declared).
  Connections to a destination already reported take what is left of the 64.
  A socket flood cannot hide an `exec` within one scan (the source's rate limit is still shared by
  `exec` and `net`). Each heartbeat carries
  `poll_s`, the longest time between the starts of two scans since the last one; past 10 s the
  heartbeat is sent at once and the reader declares DEGRADED `scan_slow` (seen in an adversarial review:
  four sleeping processes with large argv had stretched the poll to about 70 s, under the 90 s
  heartbeat bound, with nothing declared). A poll between 2 s and 10 s is not declared: the
  processes that lived less than such a poll may be unseen with nothing in the evidence. **The
  agent can force `scan_slow`**: many processes with large argv, or many cmdlines with a full
  first 4 KiB, make a scan slow enough; that is declared, not silent, and it degrades the
  sensor's sight for the session. Gaps and silence are
  declared, never taken as clean: a missed heartbeat (90 s) is UNAVAILABLE
  `heartbeat_missing`, a jump in the sequence is DEGRADED `sequence_gap`, a terminated sensor or
  a gone pod is UNAVAILABLE, an observation the engine socket lost is DEGRADED `record_failed`
  and read again from the log's replay, and an open session whose reader was lost in a
  controller restart is declared UNAVAILABLE `reader_lost` and aborted. After a close the
  reader may stay blocked on the log stream for up to 120 s (its read timeout); it records
  nothing in that time. A root, `CAP_KILL` or `CAP_SYS_PTRACE` agent can stop or kill the sensor,
  which restricted forbids; but **a restricted agent can still end the sensor at will**: the
  sensor runs in the agent container's process namespace, so when that container's first
  process exits, crashes or is OOM-killed (after filling the pod's memory through a
  memory-backed volume or shared memory, say), the container restarts and the sensor dies with
  it. On kind, in each of three OOMs the agent was `OOMKilled` and the sensor ended with exit
  code 137 at the same moment (seen in an adversarial review). The cost to the agent is a visible restart
  of its container. It is declared in the evidence within about a second (UNAVAILABLE
  `sensor_terminated`); the session stays `observing`, unobserved, until its TTL or an
  extension: a replacement sensor follows only in an extended session, at most 4 times, and
  after that the rest of the session is unobserved (declared). An observation whose answer from the engine was lost may be recorded twice (the
  same sensor and `seq`, read again from the log's replay), and a line the engine socket fails
  on every time keeps the reader on it, declared (`record_failed`, then `heartbeat_missing`). The
  `[omitted]` and `[truncated]` markers can be written by the agent itself.
- **The count of processes not stopped, and the inventory.** Each heartbeat says what the scan
  that began at `scan_start` counted: processes `stopped` and `not_stopped`, of any uid, every
  thread read (a process is stopped only if all its live threads are in state `T`; a tracing stop
  is not). A process that ended or appeared while the scan ran counts as not stopped. Left out are
  only the sensor and PID 1, by the pid and start time they had when the sensor began, never by
  name, and zombies with no live thread. A scan that met a cap (4096 processes, 8192 threads),
  took over 10 s (measured to the end of its last read) or could not read something says `complete: false` with the reason and null
  counts, never a zero: **the agent can force that** (many threads or processes), and it then
  blocks a "held", never earns one. Limits. (1) PID 1 is the pause process only in a pod that
  shares its process namespace; in any other it is the agent's own first process, and a count of
  zero there says nothing: whoever reads it must check the pod's spec. (2) `still_since` is the
  start of the first scan with everything stopped, whose CPU times and context switches are the
  baseline; an increase, a thread that appears or goes away, a process not stopped, a traced one or
  PID 1 in an unexpected state ends it and is counted (`still_breaks`, with the last code and time).
  `still_problem` says why a whole scan did not find the pod still, from the first one on, and a
  change of it is told at once. A process of the agent that someone traces shows as
  `not_stopped`, not as `traced`: the kernel gives it the state `t` when it stops, which does not
  count as stopped (the inventory shows that `t`). In practice `traced` is seen for PID 1. So a
  count over zero after a stopper that succeeded is never "only" a process at work. To take the baseline the
  scan reads every thread twice and both readings must be equal. A process that woke, worked and
  stopped again between the end of the suspend container and the first reading of its threads in
  that scan is not seen. If it never looked stopped in between, that lasts until the sensor's next
  heartbeat (30 s and one scan, some 32 s): the sensor sees it run and has nothing new to say. The
  suspension is then `held` with the pod stopped, and what it did in that time is not told. Nor is, once
  there is a baseline, a process that starts and ends between two scans (a short `kubectl exec`):
  it leaves no thread to compare. (3) Only `verify` and the later looks decide on these fields
  (above). The heartbeats are recorded as `(pod, heartbeat)`, and the controller refuses
  one that lacks a field or contradicts itself (`line_rejected`).
  **A heartbeat that came and was not stored** (the source's rate, which a burst of `exec` events
  spends, or its size) is declared DEGRADED `heartbeat_dropped`, and an inventory
  `inventory_dropped`; `heartbeat_missing` only says that none came. Each is declared once per
  sensor, so whoever decides on a count must ask how old the last **stored** `(pod, heartbeat)`
  is, never rely on no `heartbeat_missing`. The inventory (`(pod,
  inventory)`, every 60 s) lists at most 256 live processes (no argv) and 128 TCP connections,
  with totals and `truncated`; connections that cannot be read are null.
- **What the sensor costs the pod.** Its CPU and memory count in the observed pod. Measured on kind:
  25.2 MB and 0.22 s of CPU in 64 s beside an idle agent; with 8300 threads of the agent, 26.6 MB
  and 11.2 s of CPU in 67 s (17 % of a core, a third of that pod's 500m limit). The agent can force
  that, up to the threads a scan reads (8192), at the cost of its own pod. An agent within 8 MB of
  its memory limit is OOM-killed when the sensor is attached (it was so before the count, too).
- **Evidence before the action.** The engine writes `pre_action_evidence` right before
  `authorize`: the last inventory, its age and totals, or `no_evidence` with the reason when there
  is none, it is older than 120 s (two intervals), its time cannot be read or its content was
  lost. The inventory names its pod by uid, the one the controller attached the sensor to: with
  another uid than the target's (a pod made again under the same name) or none, the event says
  `no_evidence` (`inventory_other_pod`, `inventory_pod_unknown`) and cites nothing. One that came
  and was dropped by the session's limits is `inventory_dropped`, not `no_inventory`. The action goes on in every case (ADR-016 item 10), so an agent that floods or ends the
  sensor can make the event say `no_evidence`, declared; it cannot stop the containment with it.
  The inventory comes through the controller (`origin: controller`): a compromised one can forge
  it, as it can the heartbeats.
- **The sensor's log stays on the node.** The kubelet keeps each container's log, the sensor's
  included, for the pod's life. The sensor omits, before it writes: the values, to the end of
  their line and quotes included (`Cookie: a=b; s="X"`, `Digest ... response="X"`), of the
  headers, also glued to curl's `-H` (`-HAuthorization: Basic X`) and as a quoted JSON key
  (`{"Authorization": "Basic X"}`), `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `Private-Token` and `X-*-Key`,
  `X-*-Token` and `X-*-Secret` headers, `Bearer` values (the word and its value in one argv item;
  with no header before it, not a value in quotes of its own) and the `Basic` values of a header, the password of a URL and an http(s) URL's token alone
  (`https://TOKEN@host`; both run to the last `@` before the host, so an
  `@` or a `'` inside the password is omitted too), sensitive `NAME=value` (spaces or tabs around
  `=` too) and `NAME: value` assignments whose name ends in `KEY`, `TOKEN`, `SECRET`, `PASSWORD`,
  `PASSWD`, `PASS` or `PWD` (a JSON key in quotes too, `"password":"X"`, and one whose quotes are
  escaped inside a shell string, `{\"password\": \"X\"}`), the value quoted or not: a
  value in `'` or `"` is omitted whole, spaces included, up to its closing quote (one followed by
  the end, a space or one of `,;}])&|<>`; inside double quotes a backslash escapes the next
  character, so `"a\" b"` is one value; a first quote of its kind glued to more text, or a
  single-quoted `\'` before a delimiter, runs the value to the end of the item) or, when none
  follows, to the end of the item (a quoted part glued to an unquoted value, `x'a b'`, is omitted
  with it), the well-known token shapes (`AKIA`/`ASIA`, `sk-`, `sk_live_`/`rk_test_` and the like,
  `xox?-`, `gh?_`, `github_pat_`, `glpat-`, a JWT after a character that cannot be part of it), the
  glued `-p<pw>` of mysql and mariadb (`mysql -p X` takes `X` as the database, so it is kept), the
  `-p` of sshpass and the `-a` of redis-cli, glued or apart (the value after them also when it
  starts with `-`, in both stages), the password of curl's `-u` and `--user`, the value after an
  option whose name looks sensitive (when that value starts with `-` it may be the key or the next
  option, as in `redis-cli --no-auth-warning -a X`: it is omitted, and its own rule still holds for
  what follows it, so `X` is omitted too), and `aws configure set <sensitive name> <v>`; each tool
  is recognised anywhere in the command line, each one adding its flags to those of the tools
  before it in both stages (a host `mysql-primary` after `redis-cli` keeps the `-a` hidden), behind `sudo`, `env`, `timeout`, `nice` or `nohup`, and
  with options before `aws`'s subcommand. Where one of its bounds cuts an argv item (an item over
  4096 characters, or a cmdline over the bytes it reads), the sensor omits the word at the cut whole
  (the run of non-space characters before it), or, when the cut falls inside a quoted value,
  everything from its opening quote (a quoted value may hold spaces; the quotes are read again from
  the last `key=` or `key:`, so a stray quote earlier in the item does not hide the open one),
  because a value the cut splits matches no pattern: no prefix of a shape it redacts reaches the
  node's log. The controller's stage (`hunt/redaction.py`, ADR-011) redacts each of these shapes
  too, and more (see its module); both miss a secret inside a shell's text when it follows a tool's
  flag (`sh -c "mysql -pX"`), and a secret of another shape or with no shape (a `docker login -p X`,
  `htpasswd`'s or `az login -p`'s positional password, `vault login <token>`, the value of `-k`, an
  ssh remote command, a literal in a script) can still reach the node's log; the controller's stage
  misses those with no shape too. More shapes are known debt (TASK-038), each tried against both
  stages. Both miss `S` in a loose `Basic S` (no header before it in the same argv item, so also in
  `-H Authorization: Basic S` when the shell splits it), in `https://S/x@h` and in
  `http://bob:1234/S@h`: it reaches the node's log and the stored evidence. Of
  `sh -c "DB_PASSWORD=one two"` the sensor omits `one` and leaves `two` in the node's log; the
  controller's stage hides it from the evidence. So it is with `Bearer` and its value in two argv
  items, and with `Bearer "S"` with no header: only the sensor misses them. The sensor reads only `'`, `"` and `$'` as quotes: a value in
  typographic or other quotes (`“…”`, `‘…’`, `«…»`, a backtick) has only its first word omitted, and
  its later words reach the node's log (the controller's stage fingerprints the rest when it knows
  the name; with a name it does not treat as sensitive, such as `ssh_key`, it stores what the sensor
  wrote). A quoted name before `=` (`"token" = 'x y'`, as in TOML) is not recognised. Exclude
  `br-sensor-*` containers from log shippers (docs/deployment.md).
- **Secrets and policy are out of band.** `K_act`, `K_grant` and the policy ConfigMap are created
  by hand and never committed. The policy files are `subPath` mounts, so a policy change needs a
  rollout restart of the controller and the granter. Rotating a key is a manual step.
- **The local sockets trust the peer's uid.** `SO_PEERCRED` is Linux only. The sockets and the
  processes run in the Linux image; on Windows the tests of the sockets are skipped, and
  `deploy/kind/up.sh` runs in Git Bash and drives the cluster only with `kind` and `kubectl`
  whose sha256 is the pin of the OS. All containers share one group (fsGroup), so the socket's
  mode alone does not tell the controller from the engine; the uid check does. A uid outside
  that group was not tried (it needs a separate pod).
- **Single-use nonces** are shared by approvals and extensions in the engine process and are
  files under the evidence root (see above): they live in the `engine` container's evidence
  volume, which is an `emptyDir`, so they do not survive a restart of the pod. A restarted
  engine has no sessions either, and an approval is tied to one session and short-lived.
