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
- Redaction is over-cautious at the cut: the whole word that ends a cut text is hidden, so a long
  text with no spaces before the cut keeps only fingerprints.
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
  the size of a normalized event. The second stage, a separate redaction worker with a deadline,
  is recorded under TASK-024.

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
- Python is not a sandbox: these checks do not protect against code that runs inside the
  controller's own process. Keep private keys off the host that runs the controller.
- `ssh-keygen` must be installed; without it nothing is signed or verified.
- Approving does not execute actions yet; that arrives with TASK-016 and TASK-024.
