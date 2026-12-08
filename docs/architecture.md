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
redactor: the normalizer replaces it with `null` and a note. A payload that redaction refuses is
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
| | `file` | `path`, `op`, `namespace` |
| | `text` | `text`, `stream` |
| `node` (the node agent) | `net` | `dst`, `port`, `proto`, `namespace` |
| `sensors` (the session, about its sensors) | `sensor_status` | `sensor`, `status`, `reason` |
| | `limit_exceeded` | `sensor`, `dropped_rate`, `dropped_sensor_bytes`, `dropped_session_bytes`, `dropped_sources`, `dropped_total`, `window_seconds` |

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
`type`, `properties`, `required`, `additionalProperties`, `items`, `maxLength`, `minLength`,
`maxItems`, `minItems`, `enum`, `const`, `minimum`, `maximum`, and the annotations `$schema`, `$id`,
`title`, `description`, `$defs` and a local `$ref` (`#/$defs/<name>`). There is no `pattern`,
`format` or combinator: no regular expression runs over hostile text, and formats (namespace labels,
hashes, window and session ids) are checked in code without one. Types are exact (`bool` is not an
integer), lengths count code points, and the depth of a schema, references included, is bounded.
No dependency on `jsonschema`.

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
- 50 MB stored per sensor, and 500 MB for all the sensors of a session.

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
levels, overlapping parts and whole-input measuring. The M1-C stage of ADR-011, a separate
redaction worker with a deadline, belongs to TASK-024. The limits of the redactor are in
`SECURITY.md`.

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
   `bladerunner approve request.json --key ~/.ssh/id_ed25519`. It writes `request.json.sig` (or
   `--out`), never overwrites a file, and signs nothing if the bytes are not canonical. It first
   prints the proposal, any rung skip with its justification hash, and the new session expiry of
   an extension.
4. `ApprovalVerifier.verify(ApprovalRequest(payload, signatures), session)` checks, just before
   acting, in the order of `ReasonCode`; the first failure wins. It records `approval_accepted`
   (with the signed head and the head at the time of acting) or `approval_rejected` (with the
   reason and the hashes of what was received, never the signature) in the session's evidence while
   the session is open. A rejection after it is closed, or from inside another session operation, is
   only logged.
   The nonce is spent in the same step.
5. An extension of the TTL goes through `HuntSession.extend_ttl(extra, actor=..., approval=...)`,
   which asks `ApprovalVerifier.extension_verifier(session)`.

Payload version 1 carries `v`, `session_id`, `proposal_id`, `action`, `rung`, `target`
(`cluster`, `namespace`, `kind`, `name`, `uid`), `evidence` (`seq` of the checkpoint and the
`sha256` of its file, which fixes the chain up to it), `skip_from_rung` and `justification_sha256`
(both or neither: ADR-010), `nonce` (32 hex characters), `issued_at`, `expires_at` and, only for
`extend_ttl`, `session_expires_at`. An extension uses rung 0, no proposal and the session's scope
as target. `action` is a lowercase identifier (`[a-z][a-z0-9_]{0,63}`). `Scope` has a `cluster`
that defaults to `"local"`. The payload is strict: unknown keys, floats and anything that is not
the exact canonical spelling are refused.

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
that need two people (two distinct principals), the maximum validity of an approval (at most 15
minutes) and the clock skew (60 seconds by default). Building that policy from configuration is
TASK-022. Other limits: at most 4 signatures and 8 KiB of payload per request; at most 4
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
- `ssh-keygen` (an OpenSSH that supports `-Y sign` and `-Y verify`) is a system requirement, not a
  Python dependency. It is looked up only in absolute `PATH` entries, never in the current
  directory. If it is missing, signing and verification fail closed.
- Approving does not execute anything yet. TASK-016 and TASK-024 will bind execution to the
  session's `authorize` transition together with the `approval_accepted` record.
- The only CLI command of this task is `bladerunner approve`. The rest of the hunt CLI belongs to
  TASK-024.
- The target UID comes from a `TargetResolver`; until the controller (TASK-024) provides one, only
  the test double `StaticTargetResolver` exists.
- The signed checkpoint heads are a partial external anchor for the evidence; the seal hash must
  still be kept outside the evidence directory.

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
