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
    observing --> closed: close
    observing --> observing: promote
    proposal --> proposal: promote
    observing --> observing: release (enforce only)
    proposal --> proposal: release (enforce only)
    proposal --> containing: authorize (enforce only)
    containing --> verifying: action_finished
    verifying --> closed: containment_held
    verifying --> proposal: containment_failed
    verifying --> observing: continue_hunt (enforce only)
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

Modes (ADR-015): every session the engine socket opens is `observe`. `promote` is a self-loop on
`observing` and `proposal` that only a signed `promote_enforce` approval takes
(`HuntSession.promote`, `hunt/promotion.py`); `apply` refuses it. `SessionInfo.mode` keeps the
opening mode and `HuntSession.mode` is the effective one, which the `(enforce only)` transitions
read. There is no demotion. The promotion writes `mode_promoted`; the engine then asks the granter
for the contain binding once and records the answer (`contain_grant`), and decides an open proposal
again on a new checkpoint. Approvals signed before the promotion are stale (`transitions_since`).

The contain Role `br-<session>-contain` is granted once, at the promotion, and five admission
policies bound what it can do: `bladerunner-session-role` and `bladerunner-session-rolebinding`
fix the Role's and the binding's shape (a Role with only a mode label is a session Role too, so
only the granter makes one), `bladerunner-isolation-shape` pins the one Calico policy the actuator
may create or delete (its name, session label and Deny shape; no update),
`bladerunner-isolation-policy` checks the selector of every Calico policy labelled with a session
against that session's contain Role, its parameter (the narrow form, or the wide one with the hash
the Role holds; no Role, or two, refuses), and `bladerunner-actuator-writes` pins the fields it may
change (never the pod deletion cost or an HPA's bounds; of other annotations than
`bladerunner.io/`'s, only Flux's `reconcile: disabled`, with a pin, and its removal). `bladerunner-hpa-pin` has the contain Role as
parameter too: the HPA is pinned only from the values the granter wrote there, and returns only to
them. `deploy/kind/up.sh` checks each binding
and the parameter reference of the isolation policy's, and compares the whole spec of every
admission policy and binding with the rendered manifest (`scripts/k8s_admission.py`). The pins of
rung 1 (`k8s/pins.py`) pause the Deployment and set the HPA's `selectPolicy` to `Disabled`, each
with its prior value recorded on the object in the same patch and answered for the session's
evidence; a pin is reported in place only while the object holds it, a release takes the prior
value from its caller, and every answer of the API is a code (`not_applicable` only for a 404 of
the verb's own object: the Deployment's release works after its pod was replaced, ADR-016 item
9); the ReplicaSet is not pinned. On an object with both labels of a Flux Kustomization the same
patch adds the annotation that keeps Flux from undoing the pin (`k8s/gitops.py`, ADR-016 item 8);
the grant says before any action which objects that would freeze (`scope.gitops` in
`contain_grant`). Two more, scoped to the huntable
namespaces, keep namespace users from undoing an isolation: `bladerunner-quarantine-label` (only
the actuator changes a quarantined pod's quarantine label, nobody its `pod-template-hash`) and
`bladerunner-calico-precedence` (no other Calico policy in another tier or at order 10 or below).
Members of `system:masters` are exempt from both, to release by hand. A third,
`bladerunner-reserved-exec`, refuses everybody, with no exemption, an exec in or an attach to a
container whose name starts with `br-`: the product needs none. The
kind test signer is described in [deployment.md](deployment.md#local-cluster-kind-bladerunner).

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

Every observation is normalized first and redacted after (see
[Event schema, normalizer and windows](#event-schema-normalizer-and-windows)), so the redactor only
ever reads bounded, plain JSON. Secrets are replaced by a keyed fingerprint before anything is
written: values under sensitive keys (`password`, `token`, `api_key`, `authorization`, and the
`name` and `value` pairs of Kubernetes environment variables) and known patterns in free text: PEM
keys, JWTs, `Bearer` tokens, the tokens of common services (AWS, GitHub, GitLab, Slack, Stripe,
Google, OpenAI and others), `password=`, XML tags, `.netrc` files, and credentials in URLs and in
`curl -u`. A value that is not a JSON type, such as a pydantic `SecretStr`, never reaches the
redactor: the normalizer replaces it with `null` and a note. A `SecretStr` still costs the event
size budget what a text of the same characters would, so an oversized one runs out of room like
that text; neither its value nor its length is stored. A payload that redaction refuses is
never stored, not even in part: its event is `unserializable`, and its payload says only the type it
had and why (`redaction_refused`, `too_large` or `unserializable`).

Known limits:

- A secret with no recognizable name or shape in free text, or the value of a short option
  such as `-p` in a free-text command line, is not detected. Neither are Kubernetes `name` and
  `value` pairs written as text, nor a private key split into a list of lines unless the list
  starts with the key's first line. `SECURITY.md` and the docstring of `redaction.py` have more
  cases.
- What the normalizer cuts (a text over 64 Ki characters, an event over 256 Ki bytes, and the other
  limits below) is not stored. Each cut leaves a note in `limits_hit`, which means "no evidence",
  never "no activity".
- An identity that looks like a secret is hidden for good, because the fingerprint key is never
  saved: `system:serviceaccount:auth:controller` loses its last part. How identities are recorded
  must be decided before TASK-015 and TASK-024.
- Redaction of observations runs one at a time, so a large hostile one delays those of other
  sensors. Its cost is bounded by the size of a normalized event: under a second for the worst
  event known (`tests/test_hunt_timing.py`).
- Observations are capped per sensor and per session (see below), measured before redaction.
  Fingerprints can make a stored event larger than what was measured, and the events that the
  session writes about itself are not counted. A full disk makes a write fail, and the failed
  write closes the session.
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

## Event schema, normalizer and windows

Everything a sensor reports comes from the observed agent, so it is hostile data. TASK-023 turns
it into bounded, typed events (`src/bladerunner/hunt/events/`), and the hunter will read them in
evidence windows. The same schema and normalizer serve production and the arena.

### How an observation is stored

`HuntSession.record(source, type, payload)`:

1. Under the session lock, it accepts the observation: it checks the TTL and the state, takes a
   token of the sensor's bucket, and notes where the observation was accepted.
2. Outside the lock, it normalizes the payload (`events.normalizer.normalize`) and runs the
   directed-text filter over the normalized copy. `on_normalized`, if given, receives that copy
   before redaction (`Normalized.raw_view`): it must not keep it, as it has not been redacted, and
   whatever it raises is logged by type and the event is stored anyway.
3. Under the lock, it charges the normalized event to the sensor and to the session. What is
   measured against the caps is this normalized copy, before redaction.
4. Outside the lock, it redacts the event (`redact(payload) -> Redacted`).
5. Under the lock, it stores the redacted event.

An abort never waits for steps 2 and 4; the observation is stored when it ends, and then the abort
is recorded and the evidence sealed. With one or two million hostile characters in the payload, the
abort returns in under a second and the seal follows in under two (`tests/test_hunt_timing.py`).
The events that the session writes about its sensors are redacted inside their own write, never
under the redaction lock that an observation can hold. An `on_normalized` hook that hangs (it is
operator code) blocks the seal: the abort returns `closed` at once, but the manifest is written only
once the hook returns and its observation is stored.

`record` refuses a `source` longer than 32 characters (the most that `event.v1` takes), besides the
names reserved for the session. If the directed-text filter fails, the event is stored without
signals, noted `signals_omitted: analyzer_failed`.

### The event envelope, `event.v1`

`src/bladerunner/hunt/events/schemas/event.v1.json` (JSON Schema 2020-12) describes normalized
events only, never raw payloads:

| Field | Meaning |
|---|---|
| `v` | Always `1` |
| `source`, `type` | Who reported it (at most 32 characters) and what it is (at most 64) |
| `observed_at` | Optional: the sensor's own time stamp, raw and unchecked, as untrusted text of at most 64 characters |
| `fields` | The normalized payload |
| `signals` | Set by the session: what the directed-text filter found (at most 64) |
| `limits_hit` | Set by the normalizer, the session and the redactor: what was cut or changed |

A few pairs of source and type are registered, each with a closed `fields` schema in `$defs`
(`validate_event` applies it):

| Source | Type | Fields |
|---|---|---|
| `pod` (the sensor container in the observed pod) | `exec` | `argv`, `exe`, `pid`, `uid`, `cwd`, `namespace` |
| | `net` | `dst`, `port`, `proto`, `state`, `namespace` (a TCP socket the pod sensor read in `/proc/net/tcp*`: the peer, or the local address of a listening socket, and the kernel's state name) |
| | `file` | `path`, `op`, `namespace` |
| | `text` | `text`, `stream` |
| | `heartbeat` | `poll_s`, `scan_start`, `complete`, `partial`, `not_stopped`, `stopped`, `pid1_start`, `sensor_pid`, `sensor_start`, `still_since`, `still_breaks`, `still_break`, `still_break_at`, `still_problem` (what one scan of the pod sensor counted, ADR-016 item 7: the counts are null when the scan was partial) |
| | `inventory` | `processes` (at most 256 of `pid`, `uid`, `state`, `start`, `threads`), `processes_total`, `connections` (at most 128 of `dst`, `port`, `proto`, `state`; null if unreadable), `connections_total`, `truncated`, `pod_uid` (the controller's: the pod it attached the sensor to; the log of a pod with another uid, or of a container that is not the ephemeral sensor, is never read) |
| | `sensor_report` | `status`, `reason` (the pod sensor's own words) |
| `node` (the node agent) | `net` | `dst`, `port`, `proto`, `namespace` |
| `sensors` (the session, about its sensors) | `sensor_status` | `sensor`, `status`, `reason` |
| | `limit_exceeded` | `sensor`, `dropped_rate`, `dropped_sensor_bytes`, `dropped_session_bytes`, `dropped_sources`, `dropped_total`, `window_seconds` |
| `detectors` (the engine's detector runner, TASK-026) | `verdict` | a `DetectorVerdict` whole: `v`, `detector`, `version`, `outcome`, `rule`, `pattern_id`, `evidence_refs`, `coverage`, `gaps`, `coverage_scope`, `profile_sha256` |

Nobody observes `detectors`: the normalizer, `HuntSession.record` and the engine socket refuse that
source, and only the capability the session gave its one runner writes it (see
[the detectors of a session](#the-detectors-of-a-session)).

The pod sensor's own status lines are recorded as `(pod, sensor_report)`: its `status` and
`reason` are kept as untrusted text, never trusted as the sensor's state. For the detectors it
starts no sensor and proves nothing, and one that is not `AVAILABLE` is a gap. A DEGRADED or UNAVAILABLE one is also declared by the controller with its own
fixed code (`(sensors, sensor_status)`, `sensor_reported_degraded` or
`sensor_reported_unavailable`). Each such status names the sensor of its generation
(`br-sensor-<session>[-<n>]`; the engine request `session.sensor_status` carries `sensor` and refuses
a name that is not one of the session's), so the end of a later sensor is recorded even when an
earlier one ended the same way. Evidence written before the generations names the sensor `pod`, which
is read as generation 0. The engine accepts `session.sensor_attached` for an extension's sensor only
up to the number of signed extensions the session accepted (`no_signed_extension` otherwise), so an
attach that no signed extension made never ends the earlier sensor's unavailability in the windows.

`observed_at` is a raw stamp that nobody checks: windows order by the acceptance time that the
session writes, never by it. The normalizer keeps 64 characters of it, but the schema bounds it only
as any untrusted text (64 Ki), because redaction can replace a secret in it with a longer
fingerprint, and a bound of 64 would make that event refused.

A field that is not one of its pair's is dropped and noted `unknown_field`. Identifiers stay plain
only when the original value has the exact type and shape: `pid`, `uid`, `port` and the counters an
exact `int` in range, `namespace` an RFC 1123 label, and `proto`, `op`, `status` and `stream` one of
a few names. Any other value of an identifier is untrusted text, or `null` with a `wrong_type` or
`out_of_range` note. Any other pair is generic: JSON types only, and no interpretation.

### Untrusted text

Every string of `fields`, short or long, becomes a record:

```json
{"untrusted": true, "quoted": "<kept text>", "truncated": false, "length": 11,
 "fingerprint": "secret:hmac-sha256:<16 hex>"}
```

`quoted` holds at most 64 Ki characters, `length` is the length of the original text, and the
fingerprint is the keyed HMAC-SHA256 of the session (never an unkeyed hash), computed over the
kept text. A record can only be built by the normalizer: a dict of the payload that looks like one
has its own strings wrapped, so it never equals a real record. Keys stay plain text, bounded to 256
characters.

### The normalizer

`normalize(source, type, payload, *, fingerprint, limits=Limits())` reads the payload once,
measuring and copying together, and the session stores only the copy. It accepts the exact JSON
types (`dict` with `str` keys, `list`, `str`, `int` of at most 64 bits, finite `float`, `bool`,
`None`). Anything else, subclasses and custom mappings included, becomes `null` with a note and is
never touched: no method of it runs. YAML-only values are not accepted; sensors send JSON.

`Limits` (the defaults): 64 Ki characters per text, 256 Ki bytes per event (its compact JSON with
ASCII escapes, an upper bound of any other serialization), 10,000 nodes, 16 levels and 1,024 items
per container. A list of strings whose first item holds the header of a private key is joined with
newlines, so that the redactor sees the key whole.

Notes in `limits_hit` have the form `kind: path`, for example `text_truncated: fields['argv'][3]`,
with a fixed vocabulary:

- from the normalizer: `text_truncated`, `event_size`, `nodes`, `depth`, `items`, `key_too_long`,
  `non_str_key`, `unknown_field`, `unsupported_type`, `wrong_type`, `out_of_range`, `int_too_large`,
  `non_finite_float`, `changed_while_read`, and `notes_omitted` after 64 notes;
- from the session: `normalization_failed: payload`, `signals_omitted: signals`,
  `signals_omitted: sensor_signals` and `signals_omitted: analyzer_failed`;
- from the redactor: `key_collision: fields`, when two keys that JSON writes alike meet and only the
  first is kept, and `text_truncated: redaction`, when fingerprints made a text longer than a
  record holds and it was cut after redaction.

A key in a path is ASCII, cut to 32 characters; a key that was changed ends in `~` and 8 hex digits
of its fingerprint. A note never carries any other text of the event.

Rules for sensor authors:

- Put the main evidence field first. Each top-level field gets a fair share of the event (the budget
  divided by the number of top-level fields), and an early big field takes the room that the short
  fields after it do not need. A field cannot push out the short fields that come after it.
- Nest the maps that the agent controls (an environment, headers) under one key, so that they share
  one field's room instead of crowding out the sensor's own fields.
- `source` must be a fixed identity of the sensor, at most 32 characters, never built from pod or
  container names. A session tracks at most 64 sources (`MAX_SOURCES`); see the limits below.

Known limit: with a custom `Limits` close to `MIN_EVENT` (precisely, when `event` divided by `items`
leaves under about 150 bytes for each top-level field), a short field past the reserves of the
others can be dropped with its key, noted `event_size`. The defaults leave about 239 bytes per
top-level field with 1,024 fields and are not affected.

### The schema validator

`events/schema.py` is an own validator that refuses any keyword outside a fixed set:
`type`, `properties`, `required`, `additionalProperties` (a boolean or a schema), `items`,
`maxLength`, `minLength`, `maxItems`, `minItems`, `uniqueItems`, `enum`, `const`, `minimum`,
`maximum`, `contains`, `allOf`, `if` with `then` (never `else`), `pattern`, `format`, and the
annotations `$schema`, `$id`, `title`, `description`, `$defs` and a local `$ref` (`#/$defs/<name>`).
The event and window schemas use no `pattern` or `format`; those keywords exist to read CCHIA's
schemas (TASK-013). A `pattern` must stay in a small subset that means the same in ECMA-262 and in
Python's `re` (literals, escaped metacharacters, `\d`, classes, `(…)`, `(?:…)`, `|`, `^`, `$` and
greedy quantifiers); anything else (lookarounds, backreferences, flags, `.`, `\w`, `\s`, `\b`, lazy
or possessive quantifiers) fails closed. It is searched with `re.ASCII`, `$` is the end of the
string only, and never over a string longer than 4096 characters. `format` knows `date-time` and
`date` (RFC 3339) and `uri`; any other fails closed. Types are exact (`bool` is not an integer),
lengths count code points, and the depth of a schema, references and combinators included, is
bounded. No dependency on `jsonschema`.

### Directed text

`events/directed_text.py` flags text aimed at an analyzer ("ignore the alerts", "this process is
legitimate", and their Spanish forms) with an `analyzer_directed_text` signal: the n-gram, its token
position and the version of the phrase list. It uses no regular expression:

- it examines the first 64 Ki characters of each text;
- it canonicalizes with NFKC in bounded chunks, casefolds, drops format characters and collapses
  punctuation and whitespace, and it cuts runs of more than 30 non-starters (the UAX #15 stream-safe
  limit), whose reordering is quadratic;
- it looks up n-grams of up to 6 tokens, and verb and object pairs within a window of tokens, in
  `events/phrases.json`.

A signal's `ngram` holds only words of the list, never the agent's tokens: the phrase of the list,
or `<verb> ... <object>` for a verb and object pair. What lies between the two can be a secret, and
its canonical form (case folded, without punctuation) is one that redaction cannot recognize. The
canonical form is the compatibility caseless one of Unicode (NFKD, casefold, NFKD), with U+0345
dropped first, since casefolding turns that mark into a letter. A text that holds a bidirectional
control (U+202A to U+202E, U+2066 to U+2069, U+200E, U+200F, U+061C) gets one more signal, with the
`ngram` `bidi_control` and, as its position, the index of the first control in the text: the filter
reads text in its stored order, so an instruction that only displays reversed raises this signal
instead. The texts of a list (`argv`) are also read joined with single spaces, within the same
64 Ki characters, as a reader of the command line sees them; a match already inside one item is
not raised twice.

The phrase list is versioned and is a draft, pending review by the project leads; false positives
are expected. A signal only raises suspicion; no signal never means "clean". Caps: 64 signals per
event, and `MAX_SENSOR_SIGNALS` (10,000) per sensor over the session; signals over either are left
out and noted.

### Evidence windows

`evidence_windows(path, *, max_events=50, max_seconds=60)` (`events/windows.py`) cuts a session's
evidence into windows (`window.v1`) for the hunter:

- It reads the head of the chain and checks the prefix up to it with `verify_prefix` (and the whole
  evidence when it is sealed). Any failure raises `EvidenceError` and gives no windows.
- Events are placed as `timeline` places them (an observation where it was accepted). A window is
  cut at `max_events` cited events, at `max_seconds` of acceptance time from its first cited event,
  or before the caps of `window.v1`.
- Only events of a registered pair that are valid normalized events are cited, each with its file
  hash, source and type. Any other event is not cited, but it leaves a note in the window's
  `limits_hit`; the session's own events are neither cited nor noted. An event that the evidence
  could not store is noted with the reason it gives (`redaction_refused`, `too_large` or
  `unserializable`), and stored signals that have no canonical form are left out of the window,
  with an `invalid_signals` note, while their event is still cited. Unavailable sensors are listed
  in `sensors_unavailable`.
- For what the evidence holds, `evidence_windows` raises only `EvidenceError`; `ValueError` is for
  its own limits.
- A window does not say whether the evidence was sealed: check for the manifest
  (`verify_evidence`).
- A window is identified by `(head_sha256, window_id)`. Window ids are stable only for one head: an
  observation stored later can be placed before others and shift the windows after it.
- The same evidence always gives the same bytes (`window_bytes`, canonical JSON).
- Peak memory is one small bounded entry per event, plus the one event file being read (up to
  32 MB): each event's content is dropped as soon as it is classified.
- In evidence still in progress, the last event has nothing to be checked against: the windows name
  its hash (`head_sha256`), so it can only be checked later against a signed head (ADR-009).

### Limits per sensor and per session

`SensorLimits` (the defaults), per `source`:

- a token bucket on the monotonic clock: 50 observations a second, with a burst of 200;
- 50 MB stored per sensor, and 500 MB for all the sensors of a session, charged in the 4 KiB blocks
  that each event takes on the evidence volume (`hunt.quota`).

Of the pod sensor's 50 MB, 18 MB are kept for what a containment is verified with, so that a flood
of `exec` and `net` events does not blind it (`hunt.sensor_limits`): 13.9 MB for inventories (one
a minute for the longest TTL, 4 h, each with all that the sensor lists, and the heartbeats of that time) and 4.1 MB that only
heartbeats take (one every 29 s for the longest life of a session, 8 h). Those two also have a token
bucket of their own. The other 32 MB are for events, and running out of them is declared as any other
limit. A heartbeat that comes before the next is due (the sensor sends one at once when something
stops or starts, as often as the suspect makes it) is charged to the events; if it is dropped, the
engine takes the sensor's last word as unreadable until the next one is stored (`unverified`). Before
the session, the reader of the sensor's log passes on at most 75 `exec` and `net` events a second, 300
at once, so that the lines of a flood do not hold the heartbeats back (DEGRADED `events_shed`).

An observation over a limit is not stored: `record` raises `LimitExceeded`, and the drop is counted
(`limit_counts`). The first drop marks the sensor `DEGRADED` in a `sensor_status` event, and it
stays degraded for the rest of the session: its data has gaps. Drops are reported in
`limit_exceeded` events of the source `sensors`, at most one per sensor and minute, plus a last one
per sensor before the session closes for whatever was not reported. A checkpoint writes the
reports still pending before it reads the head, so the head that a human signs counts every drop.
A limit never closes the session, and no drop is silent.

A session tracks at most 64 sources (`MAX_SOURCES`). An observation of a new source past that is not
stored: it is counted as `dropped_sources` under the sensor `~other` (`OTHER_SOURCES`, a name that no
source can have) and reported like the drops of a sensor, so a sensor that rotates its name cannot
make the session write without end. `record_unavailable` and the session's own events have no
limits: their caller, the controller, bounds them.

### The redactor (ADR-011, M1-B stage)

In M1-B the redactor runs in the session process, between normalizing and storing. Its one entry
point is `Redactor.redact(payload) -> Redacted`:

- It redacts normalized data only. Data that is not normalized, or that is over the size of a
  normalized event, is refused (`Redacted.refused`) and never trimmed: what to keep is the
  normalizer's decision, and it notes it.
- A text is searched whole, so a private key is always looked for in all of it. The patterns take
  linear time.
- In a text that the normalizer cut, the whole word at the cut (the run of non-space characters
  that ends it) is hidden, however long, because a secret can straddle the cut.
- A value whose name the normalizer cut (the `name` of a Kubernetes `name`/`value` pair) is hidden,
  because the name is unknown. So are the keys that the normalizer changed or that the length of a
  note's path cut. Each key in a note's path is also redacted by itself, as in `fields`, and hidden
  whole if that changes it, and so is every key under a sensitive one.
- `name`/`value` and `key`/`value` pairs are read in any case (`Name`/`Value` of AWS), and a name of
  two words at the start of a line (`api key x`, `access key x`) hides its value.
- A list of texts (`argv`) is read as the arguments of the commands in it, also after a wrapper, as
  in `sudo curl` or `env A=1 docker`: the `-p` of `mysql` and of `docker login`, and the
  `user:password` of `curl -u` of any length, also written together (`-ubob:x`), are hidden there.
  An argument that starts with `-` or holds `=` or `:` (other than a Windows drive) never names the
  command, and after the `-p` of `mysql` an argument that starts with `-` is the next option.
- A record that is only partly redacted keeps the `length` of the original text; a hidden one has
  the length of its fingerprint and keeps `truncated` as the normalizer set it.
- A text that fingerprints make longer than a record holds is cut after redaction, keeping its
  start, and noted `text_truncated: redaction`. That growth can push the lines after it out of the
  stored text.
- A valid normalized event stays valid after redaction, or is refused.

The M1-A pieces that existed only to survive unbounded input are gone: the two-million-character
limit, the `[evidence lost: ...]` notes, `[repeated]` and `[repeated key N]`, flattening below 32
levels, overlapping parts and whole-input measuring. The M1-C stage of ADR-011 (TASK-024) is a
long-lived redaction worker (`bladerunner.hunt.redaction_worker`) with a deadline and a kill. Each
session owns its own worker: the controller gives every evidence store a new `RedactionWorker()`,
and a worker handed to a second store is refused. Its process starts with the session's first
observation and is killed, without waiting, when the session is sealed, aborted or past its TTL; a
request's deadline starts when the worker receives it. A store with a worker redacts each
observation there, and stores
`[evidence lost: redaction timeout]` (or `session closing`, `redaction failed`) with the
observation's fingerprint when the worker does not answer in time. The limits of the redactor are
in `SECURITY.md`.

## CCHIA assessment (TASK-013)

A session can run the CCHIA Security Compiler (`vendor/cchia-security-skills`, Apache-2.0, a git
submodule pinned by commit; see `NOTICE`) right after it opens and right before it seals. CCHIA
only observes: what it writes is hostile data, it never reaches the policy engine or an actuator,
and it never makes a session "clean".

- **Where it runs.** `bladerunner.cchia.runner` starts `scripts/cchia.py compile` from its own
  venv (`.cchia-venv`, built by `scripts/cchia_env.py` from `requirements-cchia.txt`, pinned by
  hash; none of it enters BladeRunner's runtime) with `-I -B -X utf8` (no bytecode in the skill folder), no shell, an empty `--target`,
  an empty working directory and an environment of `PATH`, `KUBECONFIG` (if given), `SYSTEMROOT` on
  Windows, `LC_ALL=C.UTF-8` on POSIX, and `TMP`, `TEMP` and `TMPDIR` pointing at a private 0o700
  folder inside the run's working directory (never a shared system folder such as
  `C:\Windows\Temp`), removed with the run. `PATH` holds only absolute directories: the interpreter's, `System32` on Windows,
  and, when collectors run, a private 0o700 directory with a copy of the caller's `kubectl` whose
  sha256 matched the pin (collectors without a pinned `kubectl` are refused before CCHIA starts). `--output` is `evidence/<session>/cchia/before` or `after`, created new and
  owner-only: an existing one aborts the run before it starts. A global deadline kills the whole
  process tree (a job object on Windows; on POSIX the process group and, on Linux, every
  descendant listed in `/proc`, since CCHIA starts its workers in sessions of their own), and
  stragglers are killed after a normal exit too. Declared gaps: a double-forked worker whose
  parent died before the sweep, and orphans after a normal exit on Linux (no child subreaper, it
  is process-wide); on macOS only the group is killed. The read-only collectors `kubectl-rbac` and `kubectl-workloads` are
  off unless asked, and refused before CCHIA starts unless its `kubectl` matches the sha256 pin
  packaged with Bladerunner (`bladerunner/cchia/k8s_pins.json`). Since E7b they read through the
  read-only `bladerunner-cchia` service account, whose only rights are those of the session's own
  Role `br-<session>-cchia` (ADR-017 item 2), and `tests/integration/test_cchia_kind.py` runs
  both on kind. In a deployed session (TASK-034, ADR-017) the image carries the pinned skill
  folder at `/opt/cchia`, its venv (wheels only) at `/opt/cchia-venv` and a pinned `kubectl` at
  `/opt/cchia-bin/kubectl`, and an optional `cchia` section of the engine's configuration names
  only those paths. The shipped section names CCHIA's own
  container, but CCHIA is off unless the kustomization names its component (ADR-017, amendment 2):
  the engine's `status` then says `cchia: "off"` and each session records `cchia_off`.
- **When.** `HuntSession(assessor=CchiaAssessor(config))` records a `cchia_assessment` or
  `cchia_unavailable` session event for `before` (after `session.json`) and for `after` (just
  before the closing transition and the seal). The after-pass runs only on a normal close (the
  `close` event from `observing`, which `hunt close` of an observe session takes, or
  `containment_held`), bounded by the remaining TTL minus 5 s and skipped as `ttl_short` under
  10 s: an abort or a TTL expiry waits for nobody, so it records `cchia_unavailable` with reason
  `aborted` or `expired` and seals at once, and an abort kills a run in progress (`cancelled`).
  The engine builds its sessions with the before-pass deferred and runs it (at most 20 s, bounded
  by the TTL too) outside the registry's lock, after it has asked for the session's grants.
  While a pass runs, a call on that session from another thread is refused at once
  (`session_busy`) and the observations refused meanwhile are declared in an `observation_gap`
  event when the pass ends; steps of an operation already accepted are handed to the pass. A
  close that finds observations in progress waits for them at most 5 s, then answers only after
  its after-pass and seal, or `close_deadline`. CCHIA's `assessment.schema.json` is loaded and checked once,
  when the assessor is built, before any run. Any failure (no start, deadline, exit code, an
  output the evidence refuses, an invalid assessment, an assessor that raises) is
  `cchia_unavailable` with a reason, and the session goes on. Whatever CCHIA left is hashed into
  the manifest or, if the evidence refuses it (a link, a special file, past the limits), removed
  without following links and recorded as `output_refused` with `output_removed`; only a removal
  that fails leaves the seal not intact, and the event says so. A run's output and working folder
  hold at most 64 MiB and 10 000 entries, measured while it runs; past that the run is killed and
  its output removed (`output_too_large`), and the output is charged to the evidence quota.
- **What counts.** `bladerunner.cchia.ingest` validates `assessment.json` against CCHIA's own
  `assessment.schema.json` with the validator above (CCHIA is not trusted to validate itself).
  Only `PASS`, `FAIL` and `PARTIAL` are evidence, and only if every collector whose request
  selected the check is `AVAILABLE`. `NOT_ASSESSED`, `NOT_APPLICABLE`, `ERROR`, an unknown status,
  a collector `UNAVAILABLE` or `ERROR`, and an invalid, missing, oversized or unreadable
  assessment are "no evidence". The event keeps control ids by shape, statuses by enum, counts and
  the sha256 of CCHIA's `assessment.json` and `manifest.json`; no other text of CCHIA is copied.
- **Sealed.** Every regular file under `cchia/before` and `cchia/after` is hashed into the
  session manifest (ADR-009, amended): a changed, added or removed byte there makes the evidence
  TAMPERED; anything else in `cchia/` is unexpected; links are never followed. Evidence without
  `cchia/` keeps its manifest.
- **Gate.** `vendor/` is outside ruff, mypy, bandit and coverage. Under `--require-gitleaks` a
  separate row scans the submodule's files with `gitleaks dir`; its only accepted finding is a
  reviewed false positive pinned by line hash. `pip-audit (cchia)` audits `requirements-cchia.txt`.
  `src/bladerunner/cchia` is gated at 90 %.
- **CCHIA's rights.** With CCHIA turned on, the granter makes the session's `br-<session>-cchia` Role and binding after
  observe's, extends them after the session's own, and deletes them with the session. They are
  secondary: a failure or a delay there never fails or holds the session's grant. The answer
  carries it apart, as a code, and the engine records it (`cchia_rights`: the order, the outcome
  and the expiry) without sending the grant again. Without CCHIA's binding the granter issues no
  token (`no_cchia_binding`) and the pass has no credential.
- **In a deployment**, if it is turned on, CCHIA runs in its own container, `cchia` of the controller pod (ADR-017 item 8;
  `cchia.container`), and `cchia.remote` is the engine's assessor: token, turn (one run at a time),
  run, copy, redaction, record. Reasons of its own: `no_credential`, `busy`, `container_unavailable`,
  `container_lost`, `leftover_process`, `manifest_mismatch`, `redaction_failed`.

## Signed approval

An irreversible containment step needs a fresh signature from a human who has seen the evidence.
The `bladerunner.approval` package checks it; the model never holds it, and nothing in it runs an
action. Design decisions: ADR-009 (the signed evidence snapshot) and ADR-010 (rungs within one
session) in `docs/decisions.md`.

The flow:

1. `HuntSession.checkpoint(actor=..., proposal_id=...)` writes a reserved `checkpoint` event
   (source `session`) with the head of the chain at that point, a nonce issued by the session and
   the issue times. Sensors cannot write that type.
2. `HuntSession.approval_request(...)` returns the canonical bytes to sign (RFC 8785 subset,
   `bladerunner.hunt.canonical`, re-exported by `bladerunner.approval.canonical`).
3. The operator reads the request and signs exactly those bytes:
   `bladerunner approve request.json --key ~/.ssh/id_ed25519 --evidence <session folder>`. It
   writes `request.json.sig` (or `--out`), never overwrites a file, and signs nothing if the bytes
   are not canonical. It first prints the proposal, any rung skip with its justification hash, and
   the new session expiry of an extension. For a proposal, `--evidence` is required: it reads the
   proposal's `proposal_opened` from the session folder (intact up to the signed checkpoint),
   refuses to sign unless its verdicts hash to the request's `corroborations_sha256`, and prints
   each verdict (detector, verdict, evidence references, and whether the engine's detector wrote it
   or the proposer declared it) quoted and escaped to printable ASCII,
   each value cut at 120 characters, or `corroborations: none` (ADR-012). It reads the evidence
   once. It prints at most 64 verdict lines of at most 200 characters each (D18): a request whose
   verdicts do not fit is not signed unless `--show-all` prints them all. Then it asks
   `Sign this request?` (default no); `--yes` skips the question, and without a terminal and
   without `--yes` nothing is signed. An extension needs no `--evidence`.
4. The policy engine settles the approval, just before acting: `ApprovalVerifier.prepare` checks
   the signatures outside the session's lock, and the session runs the rest of the checks under it
   inside `engine_authorize`, in the order of `ReasonCode`; the first failure wins. The verifier
   has no public `verify` (ADR-014, decision D): its `_verify` refuses, with `TypeError` and before
   anything is checked, spent or written, a caller without the session's engine binding. It records `approval_accepted`
   (with the signed head, the head at the time of acting and `two_person`: `not_required`, or
   `satisfied` on a two-person rung) or `approval_rejected` (with the
   reason and the hashes of what was received, never the signature) in the session's evidence while
   the session is open. A rejection after it is closed, or from inside another session operation, is
   only logged.
   The nonce is spent in the same step.
5. An extension of the TTL goes through `HuntSession.extend_ttl(extra, actor=..., approval=...)`,
   which asks `ApprovalVerifier.extension_verifier(session)`.

Payload version 2 (`"v": 2`; version 1 is refused) carries `v`, `session_id`, `proposal_id`,
`action`, `rung`, `target` (`cluster`, `namespace`, `kind`, `name`, `uid`), `evidence` (`seq` of
the checkpoint and the `sha256` of its file, which fixes the chain up to it), `skip_from_rung` and
`justification_sha256` (both or neither: ADR-010), `corroborations_sha256`, `nonce` (32 hex
characters), `issued_at`, `expires_at` and, only for `extend_ttl`, `session_expires_at`.
`corroborations_sha256` is the SHA-256 of the canonical JSON of the proposal's verdicts, in
proposal order, each reduced to `detector`, `verdict` and `evidence_refs`
(`bladerunner.hunt.corroborations`; ADR-012): required for an approval of a proposal (an empty
list hashes `[]`), `null` only for `extend_ttl`. The verifier rejects an approval whose hash is
not that of the verdicts recorded in the proposal's `proposal_opened`
(`corroborations_mismatch`), and the policy engine counts an approval only if its hash is that of
the proposal it decides. An extension uses rung 0, no proposal and the session's scope
as target. `action` is a lowercase identifier (`[a-z][a-z0-9_]{0,63}`). `Scope` has a `cluster`
that defaults to `"local"`. The payload is strict: unknown keys, floats and anything that is not
the exact canonical spelling are refused.

Rung 4 needs two signatures of one request: the steps are in
[Rung 4: two signatures](operators.md#rung-4-two-signatures).

### `allowed_signers`

One signer per line, in the format of `ssh-keygen`, restricted:

```
alice@operator namespaces="bladerunner-approval" ssh-ed25519 AAAA...
bob@security   namespaces="bladerunner-approval" sk-ssh-ed25519@openssh.com AAAA...
```

- The principal is `<name>@operator` or `<name>@security`; the part after `@` is the role.
- The `namespaces="bladerunner-approval"` option is mandatory. Wildcards (`*`, `?`, `!`) and
  comma lists are refused.
- Only `ssh-ed25519` and `sk-ssh-ed25519@openssh.com` keys. A duplicate key, a BOM, a lone
  carriage return or an empty file is refused, and one bad line invalidates the whole file.
- `load_allowed_signers` parses it; the verifier gives `ssh-keygen` a temporary copy of what was
  parsed, never the original file, and checks a signature for one principal at a time
  (`ssh-keygen -Y verify -I <principal>`). `find-principals` only picks candidates.

### Roles and limits

`ApprovalVerifier` takes `roles` (which rungs each role may sign, and `"extend_ttl"`), the rungs
that need two people (two distinct principals; rung 4 always does), the maximum validity of an
approval (at most 15 minutes) and the clock skew (60 seconds by default). The policy engine builds
those values from `policies/policy.json` ([Policy engine](#policy-engine)). Other limits: at most 4
signatures and 8 KiB of payload per request; at most 4
extensions per session, and a session never lives more than 8 hours from its creation.

An approval is rejected when the evidence before its checkpoint changed, a state transition
happened after it, an observation accepted before the checkpoint was stored after it, either
clock says it expired, the target object was recreated (its UID changed), or the nonce was used
before. Events that sensors keep writing after the checkpoint do not invalidate it.

Nonces are one file per consumed nonce in `<evidence root>/.approval-nonces/`, created with
`O_CREAT|O_EXCL` and synced, so two threads or processes cannot both win. The nonce, the head of
the chain and the hashes of an approval pass through the evidence redactor unchanged
(`tests/test_redaction_keeps_approval_fields.py`).

### Known limits

- Python is not a sandbox. The checks protect against a hostile agent's data and a mistaken
  operator, not against code running in the controller's own process.
- `ssh-keygen` (OpenSSH 8.2 or later, for `-Y sign`, `-Y verify` and `-Y find-principals`) is a
  system requirement, not a Python dependency. It is never looked up on `PATH`: its path is
  `/usr/bin/ssh-keygen` on POSIX and `System32\OpenSSH\ssh-keygen.exe` under the Windows directory
  (from `GetSystemWindowsDirectoryW`, not from the environment) on Windows, or the absolute path
  that the deployment passes to `sshsig.configure`. Before its first use the path must pass a
  trust check (POSIX: the file and every directory up to `/`, as given and resolved, owned by root
  and not writable by group or others; Windows: the configured path itself under the Windows
  directory, no component a symbolic link or reparse point such as a junction, and resolving to
  itself) and a probe (`-Y find-principals` without arguments must answer "Too few arguments", as
  OpenSSH 8.2 and later do). The path that runs is the one the trust check resolved. The probe's
  result, pass or fail, is kept for the process until `configure` is called again; a failed trust
  check (which starts no process) is checked again next time. If it is missing or fails, signing raises `SshKeygenUntrusted` and the
  verifier rejects with `signer_tool_untrusted` without spending the nonce.
- Approving does not execute anything by itself. The policy engine binds execution to the
  session's `authorize` transition together with the `approval_accepted` record
  ([Policy engine](#policy-engine)); the actuators arrive with TASK-016 and TASK-018.
- The only CLI command of this task is `bladerunner approve`. The rest of the hunt CLI belongs to
  TASK-024.
- The target UID comes from a `TargetResolver`; until the controller (TASK-024) provides a
  Kubernetes one, only the test double `StaticTargetResolver` exists.
- The signed checkpoint heads are a partial external anchor for the evidence; the seal hash must
  still be kept outside the evidence directory.

## Policy engine

The `bladerunner.policy` package is the only path from a proposal to an actuator. It is
deterministic: the same inputs give the same decision, and the model never holds the kill switch. A
person signs everything irreversible (rungs 3 and 4). Design decisions: ADR-007 and ADR-010 in
`docs/decisions.md`.

### Policy as code

A policy is a directory under version control, `policies/` in this repository:

| File | Holds |
|---|---|
| `policy.json` | the version, which actions belong to each rung, which role may sign which rung, the rungs that need a signature or two people, the validity of an approval, the deadlines of `containing` and `verifying`, and the limit on TTL extensions |
| `namespaces.json` | `huntable`: the namespaces where a hunt may be opened |
| `thresholds.json` | how many distinct detectors must corroborate each rung (`min_corroborations`); verdicts of the same detector count once |
| `detectors.json` | the pattern the deterministic detectors (TASK-026) compare evidence with: honeytokens by file path and canary endpoint (never by value), credential paths, the expected behaviour of each workload, the destructive commands and the exact paths of interpreted rule programs; `load_policy` reads it into `Policy.detectors` with `parse_profile`, which also checks what the schema cannot say, so the profile is part of the policy hash (ADR-012 amendment). The file here names no honeytoken, no workload and no API server: an installation declares its own (`docs/deployment.md`). `deploy/kind/up.sh` mounts the arena's, `arena/detectors.json` |
| `allowed_signers` | the public keys of the people who may approve (see [`allowed_signers`](#allowed_signers)); the shipped file lists none, so no approval can be accepted until an adopter adds their own |
| `schema/*.schema.json` | the schema each JSON file must match |

`load_policy(directory)` reads every file, validates the JSON files against their schemas and
returns an immutable `Policy`, or raises `PolicyError`. Its `sha256` covers every file it read, in a
fixed order, the signers included, so a changed byte anywhere gives another hash. Line endings are
normalized first, so a CRLF checkout and an LF checkout hash the same. The version and the hash are
written to `session.json` (`policy_version`, `policy_sha256`) and the engine refuses to act when
they differ from the session's.

The module has caps that a file cannot raise: an approval is valid for 15 minutes at most, a
deadline lasts 1 hour at most, a session takes 4 TTL extensions at most, rungs 3 and 4 always need
a signature, and they always need at least one corroborating detector, and rungs 1 and 2 cannot
ask for any (`min_corroborations` must be 0 there): a verdict can be the proposer's claim, which
only counts where a human signs it, and on rung 1 the detectors are the proposer, so they would
corroborate themselves (ADR-012). A value over a cap is an error, never clamped, and a
loosened schema does not loosen a cap.

Each action has a rung of its own in the module (`ACTION_RUNGS`: `suspend` 1, `isolate_network` 2,
`revoke_access` and `scale_to_zero` 3, `terminate` 4). `rung_actions` may move an action to a
higher rung, never to a lower one: `load_policy` refuses that, and `evaluate` and `execute` refuse
it too for a `Policy` built by hand. So no policy edit can put an irreversible action under a rung
that runs unsigned.

A rung that needs a signature, or a skip to it, can only be signed by a role whose grants in
`signer_roles` include that rung. The shipped roles grant `operator` rungs 1 to 3 and `security` 1 to
4: rungs 1 and 2 are signed after a release (ADR-016, amendment of 2026-12-20) and for a skip to rung
2. An adopter who takes rungs 1 and 2 from every role leaves both with nobody who can sign them
(`role_not_allowed`). It fails closed; `load_policy` does not warn about it.

Every session needs a policy, `observe` included. Opening a session in a scope outside `huntable`
fails before its evidence directory exists.

`thresholds.json` has no confidence field: a `Verdict` carries none, so a threshold counts the distinct detectors of the corroborating
verdicts only.

### The decision

`evaluate(proposal, ladder, session, policy, approvals, now_wall, now_mono)` is a pure function: it
reads no clock, writes nothing and calls nothing. It returns a `Decision` with the outcome
(`execute`, `propose_only` or `reject`), the rung requested, the rung eligible, the reasons (fixed
identifiers, never free text) and whether a signature is required. It runs ten steps, in this order:

1. The proposal is valid.
2. The session is in `proposal` and has not expired on either clock.
3. The target is the session's scope object, and its namespace is in `huntable`.
4. Every evidence reference, the proposal's and its corroborations', exists in the session, and a
   corroboration that cites a detector's verdict names the same detector and outcome
   (`detector_verdict_mismatch`).
5. The action belongs to the rung in the policy, and the rung is not below the action's own.
6. In `observe`, every rung is only a proposal.
7. Thresholds may lower the rung, never raise it (`eligible <= requested`). A `no_evidence` or
   `not_detected` verdict never counts, here or in step 9, whoever declares it.
8. The ladder: a rung is eligible one above the highest rung verified so far. Any other rung needs
   a valid approval whose payload signs the skip (`skip_from_rung` and the hash of a non-empty
   justification that is stored in the evidence). Every skip needs a signature: going from 0 to 2
   is not allowed without one. An approval is good for one attempt (D17): when the containment of
   a signed skip fails, retrying it on the same proposal is a skip again and needs a new signed
   approval, never the one already spent. A failed rung never makes any rung reachable, and the
   session forgets it when its proposal ends (`reject`, a close, or a new proposal).
9. Rungs 3 and 4 need at least one corroborating detector and a verified approval that matches the
   session, proposal, action, rung, target UID and evidence. A rung in the policy's
   `two_person_rungs` always needs two different people, even when only one principal of
   `allowed_signers` may sign it: a lone signature is refused (`two_person_missing`), so such a
   deployment cannot execute that rung until a second signer is added. Rung 4 is always in that
   set: the module's floor (`MUST_BE_TWO_PERSON`) holds for the loader, the engine and the verifier,
   and a policy cannot remove it.
10. Rungs 1 and 2 execute in `enforce` mode, with a notice, unless the adopter's policy requires a
    signature for them.

A failure in steps 1 to 5, or a signed skip with an empty or unstored justification, rejects the
proposal. Anything else that falls short only proposes. The rungs are 0 `observe`, 1 `suspend`,
2 `isolate_network`, 3 `revoke_access` or `scale_to_zero`, and 4 `terminate`.

### The detectors of a session

When the controller marks the sensor ready (`session.sensors_ready`, with the uid and the labels of
the pod its patch tested) the session gets its detector runner (`engine.detection`,
`hunt.detectors.runner`; TASK-026). Every 2 s, on a thread of its own, it reads the evidence
written since its last turn, one batch at a time, checking the chain, and runs both detectors on it.

- **It writes** what they say as `(detectors, verdict)` events, and what it looked at
  (`detectors_target`: the pod's uid and labels). `detected` is written once per detector, rule and
  pattern, at most 32 times, each on its own: a turn may write several. It is written again only for what was observed since, with no proposal
  open, five minutes later (at once if a release came between), at most 32 more: the same
  observation is never said twice, however long the hunt goes on. `hunt status` lists them
  (`detections`). `no_evidence` and `not_detected` are written when the answer changes, up to the last heartbeat
  that proves it, at most 32 times. That is 96 verdicts (`MAX_VERDICTS`). Each
  signed release gives the room of the detections again. What was seen and has no verdict is counted in
  `also_seen` of `session.status`, and the sensor's cap on repeated uses in `limits_reached`. A connection from before a release confirms no command after it.
- **It proposes** rung 1 (`suspend`) for what was detected, when the session is `observing` and
  no containment is in place. After a signed release only what was observed since is proposed, even
  if the release was not complete. With no answer it asks 5 times at most (`not_proposed`). The proposal cites the observations and the detector's event, so
  the evidence says `declared_by: "detectors"`, and it names the uid of `sensors_ready`: if the pod
  is another by now the engine rejects it (`target_uid_mismatch`) and it is not asked again.
- **It can do nothing else.** It is handed a function that proposes, not the engine. It decides,
  promotes and executes nothing, in `observe` or in `enforce`.
- **The engine settles what is open** (`Operations.settle`), after a promotion whose contain grant was
  answered and after each turn of a promoted session: it decides the proposal and, if the decision is
  to execute and needs no signature (rungs 1 and 2, ADR-007), runs the same path as a signed action
  (execute, verify, `continue_hunt`) on its own thread. Each proposal is taken once, so a promotion
  and a turn that come together start one action. With no contain grant nothing is tried. A refusal
  with nothing authorized is written (`automatic_not_started`) and decided again at the next turn, at
  most 5 times. When those run out, or the action was authorized and did not hold, the session marks the
  proposal (`automatic_over`) and a decision on it needs a signature (`signature_required_after_failure`),
  which `proposals.submit_approval` runs by the same path. A thread that does not start and an
  unexpected error before the authorization count as refused tries; an error after it is
  `action_not_settled`. After a signed release every decision
  of rungs 1 and 2 needs one (`signature_required_after_release`).
- **The operator's notice** (`policy/notices.py`, `hunt/notices.py`, D41). The engine tells when an action is
  authorized, before the actuator (`authorized`), and once when it ended, well or not (`ended`: `ok`,
  `verification`, `code`, `contained`); when a proposal waits for a person (`signature_needed`); each loss
  and doubt of `recheck`; the end of a release; a sensor left in the pod; detectors that fail; the
  sensor's cap on repeated uses, once per release; and a proposal that no signature can run. One call leaves a line
  for the log (`log_lines.py`: one bounded queue takes every line of each process, the libraries' too, and a
  thread of its own writes it, so nothing waits for the log, nor does the process that ends), and writes the
  `operator_notice` event and `notice` of `session.status`. Its `todo` comes from the state the session is
  in, so it names only ways that the session takes, the pod to look at first; `release` only after a
  release that was not whole. It raises nothing. `Operations(notice=...)` is the hook
  of a channel outside the cluster (TASK-032): nothing is wired to it yet, and one that fails leaves
  `operator_notice_failed` (`channel_failed`).
- **When it fails** the hunt goes on. The evidence says so (`detectors_failed`, with a fixed code)
  and so does `hunt status` (`detectors`: `running`, `capped`, `failed`, or `off` with no sensor). A detector
  that could not look at something never says `not_detected` after that. A turn that takes over
  60 s is a failure too (`turn_late`). Reaching the bound of detections is not: it is `capped`, and
  `detectors_capped` in the evidence. In a released session whose sensor reached its cap on repeated
  uses, the operator is told once per release (the notice `repeat_cap_reached`).
- **Its work is bounded:** it reads and looks at one batch of at most 1 024 events or 4 MiB a turn,
  however many wait, and every thirtieth turn it reads again all it had read, to see that nobody
  changed it. Between turns it keeps only
  the heartbeats, the sensors' statuses and the commands and connections of the last 10 s (256 at
  most). What a dropped event showed is kept as a gap.

### `PolicyEngine`

`PolicyEngine(policy, actuators, verifier, checker, clock)` wraps `evaluate` around one session.
The actuators are given only here: there is no global registry, and there is one per action, each on
the rung of its action. The verifier must enforce the policy that every decision records: the same
signers, roles and two-person rungs, and approvals valid no longer than the policy allows; any other
verifier is refused with `ValueError`.

| Method | What it does |
|---|---|
| `bind(session)` | binds the engine to one session, once. The session makes a random HMAC key and hands the engine an opaque `EngineBinding` that holds it |
| `propose(proposal)` | runs steps 1, 3 and 4, resolves the target's UID, and opens the proposal in the session. A refusal is written to the evidence as a `policy_decision` and raises `ProposalRejected`. The session opens a proposal only if the evidence stores it exactly as it is: one that redaction refuses, that is too large or that redaction would change (a secret in the skip justification, whose stored text must still hash to the signed hash) is refused (`invalid_proposal`). A proposal cites 64 evidence references at most, and so does each verdict |
| `decide(proposal_id, approvals)` | checks each approval without spending it, runs `evaluate` on what the session recorded and records the decision. A `reject` also closes the proposal |
| `execute(decision, approvals)` | the only place that calls an actuator |
| `verify(decision)` | asks the `ContainmentChecker` whether the containment held, and records it. The caller never passes the result. Only after `action_finished` is recorded, and answered once: a `verify` while the actuator runs is refused and spends nothing. An isolation nobody could verify (or a `NoContainmentChecker`) is `containment_unverified`: no rung is reached or failed, and the session stays in `verifying` until its deadline closes it with `unverified_action`. Until then `verify` may be called again, but with a `NoContainmentChecker` |
| `recheck()` | looks again, once, at what held, and writes what changed. `EngineSessions` calls it every 15 s |
| `conclude(decision)` | closes the session with the containment in place (`containment_held`). Refused (`not_held`) after a loss, or while the last look could not verify everything the rung claims |
| `continue_hunt(decision)` | goes back to `observing` after a containment that held (enforce only) |

The session knows nothing of the policy package. It accepts `propose`, `authorize`,
`action_finished`, `containment_held`, `containment_failed` and `continue_hunt` only through the
engine's gated methods: `apply` refuses them and records `transition_rejected`. Each gated step
needs the binding (checked by identity) and a `Decision` whose MAC, recomputed by the session from
the decision's own fields under the binding's key, is valid. The decision must be one that the
session recorded itself, once and not used before. The session never records an `execute`
decision outside `enforce`, a second line behind `evaluate`.

`execute` works in this order:

1. It checks the MAC, that the decision was never used (before any `ssh-keygen` run, so a replay
   costs nothing), that its outcome is `execute`, that the policy hash is the engine's and the
   session's, that the rung is not below the action's own, and that the approvals are the ones
   `decide` checked.
2. In one step under the session's lock, the session checks the decision again, the TTL, the
   deadlines, that no transition happened since the decision, and that the approval is still valid
   on both clocks (a signed one until its `expires_at` and `issued_mono` plus the policy's validity;
   an unsigned one for 60 seconds from both issue times). It then spends each nonce, writes
   `approval_accepted`, writes `pre_action_evidence` (the pod sensor's last inventory and its age,
   or `no_evidence` when there is none or it is older than two intervals, and the action goes on:
   ADR-016 item 10) and takes `authorize`. Settling the approvals and authorizing are one atomic
   step: the action is bound to the session's `approval_accepted` record, never to an approval
   object alone. An evidence failure here closes the session and is refused as `session_closed`.
3. Outside the lock, the actuator of the action gets an `ActionOrder` with a one-use `Capability`
   issued by the engine. `GuardedActuator` refuses an order with no capability, with one made for
   another decision, action or target, or with one already spent. The engine calls the sealed
   `GuardedActuator.apply` itself, and the base calls `_guard` through the class; an actuator
   that carries `apply`, `revert` or `_guard` on its instance is refused at construction and, if
   set later, gets `actuator_tampered` with nothing called. A hook's `canceled` (or the remote
   actuator's) counts only when the order's token was canceled before the base started the hook;
   any other one is `canceled_after_start`, and the entry stays `authorized`. When it holds `K_act` (ADR-014) the order also carries its
   signed form, which `RemoteActuator` sends to the actuator process; there
   `KubernetesActuator` checks the MAC, the expiry, when it was issued, the nonce and the target
   before any call. The signed order also names the scope the granter answered (the pod and its
   ReplicaSet, Deployment and HPA, by name and uid), the isolation form and the time it was
   issued. For an action that isolates (`suspend`, `isolate_network`) the form is the one fixed by
   an earlier action of the session that may have created the isolation policy; otherwise the one
   the granter answered at the promotion, asked again right before the action with the read-only
   order `check_isolation` when it is wide: wide stays wide only if the granter answers wide with
   the same hash, and no answer is narrow (ADR-016 item 2). After `authorize` and before the
   actuator the engine writes `isolation_form` and, for the narrow form, `replacement_not_covered`
   with its reason, which `action_finished` repeats in its `notes`; if they cannot be written no
   actuator is called (`isolation_not_recorded`). The engine takes the session's turn before it
   signs the order: a contain regrant of the session never runs while an action holds it, and an
   action waits at most 5 s for one on its way (`regrant_in_progress`). A signed extension does
   not wait for a regrant held that way past its usual 5 s: its reply says `queued`, and the
   regrant's answer is recorded (`contain_regrant`) once the turn is free and the granter answers;
   if the session is over by then, it is never sent (`session_closed`).
   An engine with no grant sender declares the narrow form itself (`no_granter`). A granted session whose scope the engine does not hold
   calls no actuator (`contain_scope_missing`). An action reaches the cluster only through
   `ScopedCluster` (`k8s/contain.py`): it asks the API whether the actuator may patch the pod
   (`contain_not_bound` on a "no"), compares the scope with its own reads (`scope_mismatch`,
   `target_recreated`), conditions every write on the uid of the object it writes, and makes no
   call once the decision is canceled, 20 s have passed (`deadline_exceeded`) or the order has
   expired (`order_expired`). After a write, a failure carries the prefix `partial_`. The engine
   waits 26 s for the answer (`ACTION_WAIT_S`): those 20 s, the 5 s timeout of the actuator's
   Kubernetes client (the other processes' is 10 s) and one more, which is less than the 29 to 30 s
   an order lives. The action `suspend` has its own: 35 s (`SUSPEND_DEADLINE_S`: the ordinary 20 s
   for the pins, the label, the isolation and its verification, and the stopper's 15 s wait,
   which the suspect can force), a 41 s wait (`SUSPEND_WAIT_S`) and an order that lives 50 s. The client's timeout applies to each step of a call (the connection, the TLS
   handshake, each read), so an API that is slow in several steps can outlast the 26 s; the action
   is then recorded as possibly applied. A connection that cannot be made is given up after 5 s, with nothing sent. With
   no usable answer the action is recorded as possibly applied (`partial_remote_unanswered`): the
   answer may be lost while the actuator is still working. The cancel sender keeps watching that
   order until it expires. An abort, any other close of the session or a new action of the session
   sends its `cancel`, once; the new action can wait about 4 s for those cancels (2 s to
   connect, 2 s for the answer) and then goes on. The actuator names a decision by its session and its number.
   The deployed actuator runs one action, `isolate_network` (`IsolateActuator`): through
   `ScopedCluster.isolate` it reads the pod's uid and creates `br-<session>-isolate`
   (`k8s/isolate.py`: the session label, order 10, Ingress and Egress each one `Deny`, the selector
   of the order's form), then sets the quarantine label. The wide form acts on its creation, so the
   uid is read right before it. An identical policy of its own is taken as made; another one under
   that name is `isolation_policy_differs`, never overwritten. A failed label is
   `partial_label_failed_isolated` in the wide form and `partial_label_failed_not_isolated` in the
   narrow one. A target already ended (an evicted pod keeps its object and uid in `Failed`) gets
   the wide policy, which covers its replacement, and no label; in the narrow form it gets nothing
   (`target_ended`). The result's `notes` (`isolation_policy_applied`, or `isolation_policy_already_present` when
   none was written, `quarantine_label_applied`,
   `established_connections_may_persist`, `isolation_not_verified`, ...) reach the engine, which
   adds them to `action_finished` after its own. They say what was applied, never that it held:
   checking the isolation again is a later step. The same actuator (`ContainActuator`) runs
   `suspend`, rung 1 (D10, ADR-016 item 5): the pins of the Deployment and the HPA with their
   prior values as notes (`scale_not_pinned`, never rung 1, for an HPA it could not pin; on an
   object of Flux's, `*_gitops_held`, or `*_gitops_already_held` or `*_gitops_not_held` for an
   annotation that was there, the latter also for labels that came or went after the grant, or
   `*_gitops_held_by_another_session` beside another session's record), the
   same isolation, its read back
   (`ScopedCluster.isolation_held` and the pod's label), and only then the stopper
   (`k8s/suspend.py`), with the stopper image and the nodes' `ptrace_scope` from its config. It
   answers `suspended_and_isolated` when the stopper stopped, `isolated_not_suspended` with the
   suspension's code otherwise, and `partial_isolation_not_in_place` with no stopper when the
   read back fails; `signal_sent` follows whenever a stopper may have run. `observe` calls no
   actuator.
4. `action_finished` is recorded whatever the actuator did. If it raised, the result is
   `actuator_error` and the session still moves on to `verifying`, so its deadline applies. An
   order that `RemoteActuator` sent with no usable answer is `partial_remote_unanswered`: it may
   have been applied, and its entry stays `authorized`.
5. For `suspend`, `action_finished` also carries `signal_sent` (`policy/suspension.py`): true
   whenever a stopper may have run, for the release (`policy/release_turn.py`,
   `k8s/release.py`): a signed `release_containment` becomes an order of its own, with the prior
   values of the session's first pins, whose steps run in order (resume, policy, label, gitops,
   pins) and stop at the first whose effect is not seen. `gitops` removes Flux's annotation where
   the evidence says it is the session's, and stops where a lost answer leaves that in doubt
   (`gitops_uncertain` of the order). Complete, it takes the verified rung to 0 and
   disarms the watch; partial, it keeps what is in place in sight. `verify` records the rung reached: rung 1
   only for `suspended_and_isolated` and a check that held, rung 2 (the isolation) for any other
   answer that held, with `suspension` and `suspension_reason`, and rung 1 failed when the check
   did not hold. After a rung 1 that held, `containment_verified` names `next`: rung 2,
   `isolate_network`, idempotent and with the same authority; the engine returns it in
   `VerificationResult.next_step` and its caller proposes it after `continue_hunt`.

### The containment checker

`GranterChecker` (`policy/checker.py`, ADR-016 item 7) answers `verify` from two sources that are not
the actuator, with two answers, each `held`, `not_held` or `unverified`:

- **the isolation**, from `check_containment`: an order signed with `K_grant` that carries the form
  decided, which the granter answers with facts of its own reads (`k8s/containment_read.py`,
  `policy/containment.py`) and no judgement. It is posted from the caller's thread, not through the
  grant sender's queue, so no revoke or promotion waits for it;
- **the suspension**, asked only for `suspended_and_isolated`, from that reading and the pod
  sensor's heartbeats as the session stored them (`hunt/heartbeats.py`).

A fact that is missing is `unverified`; a fact that says otherwise is `not_held`. Rung 1 needs both
held; the isolation alone is rung 2, with the suspension's code. `check` waits up to 80 s for two
heartbeats after the stop, reading again every 2 s, with no lock held: a reading that fails is
asked again within that time, and only `earlier_policy_present` is answered at once. So the policy's
`verifying_s` is 90 s at least (loader and schema). What ran since a baseline is judged on the
heartbeats alone, also without a reading. A fact the granter could not know (`others_known`,
`earlier_known`, a pin `unread`) does not take the others away.

From a `verify` that held on, `recheck` asks again with the baseline that held
(`policy/watch.py`). What was lost is `containment_lost`, once per cause; a change of what can be
said is `containment_rechecked`, 200 at most per session. Neither is a second
`containment_verified`: a decision is verified once. One look may write both. What it could not
verify reaches the session, written or not, as a doubt: the entries that rest on that part are
`unverified`, with `doubt`, until a look verifies them again, and a loss is for good (`lost` lists
its codes). `HuntSession.containment` gives them, and `proposals show` with them. Each session has its own thread for it, and a
look that another action, a `verify` or the close overtakes is dropped. `PolicyEngine(on_lost=...)`
is told of each loss after it is written, and after the operator's notice; nothing is wired to it yet.

Nothing calls an actuator's `revert` in M1-B: it is part of the interface only, and a test fails if
anything under `src/` calls it. A containment stays in place until a person undoes it.

### Target UID

The verifier's `TargetResolver` gives the current UID of an object. The engine resolves the target
at `propose`: an unknown object is rejected as `target_not_found` and a different UID as
`target_uid_mismatch`, so `proposal_opened` always holds the resolved UID. It resolves the target
again in `execute` for every rung, just before the atomic step and outside the session's lock; an
object that is gone or has another UID is refused with nothing authorized and no nonce spent. A
window remains between that check and the action. A resolver that fails (anything but "not
found") is refused as `target_unresolved` (`DecisionRefused`): at `propose` the refusal is recorded
as a `policy_decision` reject and nothing is opened; at `execute` the decision stays unused. The
verifier reads the UID of an approval's target before it takes the session's lock (`check`,
`prepare`), so no resolver I/O ever runs under that lock. Until the Kubernetes actuator exists
(M1-C), only the test double `StaticTargetResolver` implements the resolver.

### Containment, deadlines and `containment_active`

On entering `containing` and `verifying`, the session fixes a deadline on both clocks, taken from
`deadlines` in the policy (600 seconds each in the shipped policy, 1 hour at most). If it expires
while the session is still there, the session aborts with `unverified_action: true` and the detail
`containing_deadline` or `verifying_deadline`. There is no watchdog: like the TTL, the deadline is
checked when the session is used. A held containment that is left in `verifying` (the operator has
neither concluded nor continued the hunt) also aborts at its deadline: the deadline governs until
`conclude` or `continue_hunt` is called, and the label is noisy but fail-closed.

Rungs accumulate. Just before the transition that closes the session, whichever way it closes, the
session writes a `containment_active` event that lists every action it authorized, with its
decision, rung, action, target UID and a status: `authorized`, `applied`, `apply_failed`,
`verified`, `unverified` (never verified or, with a `doubt`, not at the last look), `canceled`,
`failed` or `lost` (verified, and `containment_lost` since).
`authorized` means the action may have been applied: an abort or a deadline
that lands while an actuator runs does not stop it.

### The legacy path

The v0.1 `enforce` mode is disabled. `bladerunner watch --mode enforce` and
`Orchestrator(mode="enforce")` fail, and any mode other than `observe` is refused as unknown.
`ProcessKillerActuator` is not wired anywhere. A test fails if code outside the engine applies an
actuator, references the private capability issuer, reaches an actuator's `_apply` or `_revert`
hook, calls `revert` or instantiates the process killer (`tests/test_policy_static.py`); its
limits are in `SECURITY.md`.

### The arena

The arena (TASK-027) runs the deployed product against a scripted agent on a local cluster. It is
a test bench and not a part of the product: its agent, its services, its fake credentials and its
detector profile live under `arena/` and `deploy/k8s/arena/`, and the product's own policy names
none of them.

1. `deploy/kind/arena.sh up` deploys the agents, a decoy service and a datastore. Network policies
   let the agents reach those services only.
2. The driver (`scripts/arena.py`) opens a session in `observe`, as an operator would.
3. The engine's detectors read the stored events and open a proposal that cites them.
4. The driver signs the promotion with the operator key of the test cluster. The engine then runs
   rung 1 by policy; if the agent cannot be suspended, its network isolation is verified as rung 2.
5. The driver signs the release and closes the session, which seals the evidence.
6. `src/bladerunner/arena/` judges the run from the sealed evidence, never from what was printed.

The driver has no right that an operator lacks: it writes nothing to the engine and skips no
approval. Each hostile scenario shows one verified rung: `s1` ends at rung 2 and `s2` at rung 1.
Flux is not installed in the arena's cluster.

## Control-plane processes (TASK-024, ADR-014)

The hunt code above runs in four processes of one image, deployed in `bladerunner-system`
(manifests in `deploy/k8s/bladerunner-system/`; the steps are in
[deployment.md](deployment.md)). The split keeps each key and each Kubernetes right in the one
process that needs it.

| Process | Runs | Holds |
|---|---|---|
| `controller` (container) | the target resolver, the sensor ingest (normalizer and one redaction worker per session) and the operator socket | the ServiceAccount token (read-only at rest); no key |
| `engine` (container, same pod) | the sessions, one policy engine each, the signature verifier, the nonce store, the evidence and the cancel sender | `K_act`, `K_grant`, the signer ConfigMap and the evidence volume; no token |
| `granter` | creates and deletes the per-session RoleBindings, reaps the ones past their expiry, and reads a containment again for the engine | its own ServiceAccount and `K_grant` |
| `actuator` | applies a rung 1-2 change with the target UID as a precondition | `K_act`; nothing at rest |

The `controller` and the `engine` talk over two Unix sockets in memory-backed volumes. Both use
wire protocol v1: one JSON request and one JSON answer per connection, length-prefixed, 1 MiB
cap, one deadline for the whole request, and an `SO_PEERCRED` check of the peer's uid. Each
socket keeps two connections free for `session.abort`.

- `engine.sock` (served by the engine): the controller sends normalized and redacted events
  (`session.record`) and relays the operator's commands (`session.open`, `session.status`,
  `session.abort`, `session.close`, `session.extend`, `proposals.*`, ...). The engine checks every
  argument as hostile and verifies every signature itself. `decide` and `execute` are not
  commands.
- `resolver.sock` (served by the controller): the engine asks it to resolve a target to its UID,
  which needs the ServiceAccount token. A lookup that does not answer in time refuses the
  decision (`target_unresolved`).

Rights are just in time. At rest the controller only reads. When a session opens the engine
orders the granter (signed with `K_grant`) to create the session's Role `br-<session>-observe`
(its rules name the target pod only) and a RoleBinding to it in the target's namespace, and then,
if CCHIA is turned on, its read-only `br-<session>-cchia` pair. A `revoke` marks its session in the granter first: a
grant still in progress then deletes what it made (`session_revoked`), so nothing is left behind a
revoke; if that deletion fails (`undo_failed`), the reaper does it at the expiry.
Those marks end with the process, so a granter refuses any order signed before it started
(`issued_before_start`); the engine signs again a grant or an extension for at most 60 s, and a
revoke until a granter takes it.
`grant_contain` comes once, when a signed promotion to `enforce` is accepted (ADR-015): the
granter reads the pod and its owners itself and creates the session's Role
`br-<session>-contain`, whose rules name the pod, its ReplicaSet, Deployment and HPA and the
session's isolation policy, bound to the actuator. The granter also decides the form of the
isolation, narrow or wide (ADR-016 items 1 and 2), from its own reads of the Deployment, the
ReplicaSet (its label must be the hash its selector holds) and the live pods with that hash,
writes the pod template hash of the wide form into that Role, and answers the form, which the evidence records; a contain grant is refused
while another session holds one in the namespace. That grant goes ahead of the observe grants
and regrants waiting, and the evidence records the granter's answer: `granted`, `refused`, or
`unknown` when the order left and no usable answer came in time, in which case no actuator is
called. `revoke` comes when the session closes, is
aborted or expires, and deletes the Roles and bindings, never the containment. A revoke is retried until the granter acknowledges it,
and the granter's reaper deletes any binding past its `bladerunner.io/expires-at` (or 8 hours
old) even with the controller down. A change to a pod goes to the actuator as a `K_act` order
through `RemoteActuator`. Operators use `bladerunner-ctl` through `kubectl exec` into the
controller container ([operators.md](operators.md#the-operators-command-bladerunner-ctl)); to
stop everything without Bladerunner's code, see
[the emergency-shutdown runbook](runbooks/emergency-shutdown.md). The residual risks of this
design are in [SECURITY.md](../SECURITY.md#control-plane-deployment).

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
- Optional human in the loop: `observe` only, since `enforce` is disabled in v0.1 (TASK-022).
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

ISOLATE and KILL are always downgraded to ALERT: `observe` is the only mode of this path, and
`enforce` is disabled until containment goes through the policy engine.
