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
