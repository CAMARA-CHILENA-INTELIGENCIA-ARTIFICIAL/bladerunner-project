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

1. The first operator signs the request. The signature goes to `request.json.sig`:

   ```bash
   bladerunner approve request.json --key ~/.ssh/carol_ed25519 --evidence <session folder>
   ```

2. The second operator signs the same `request.json` with their own key. The default
   `request.json.sig` already exists and is never overwritten, so the second signature goes
   somewhere else with `--out`:

   ```bash
   bladerunner approve request.json --key ~/.ssh/dave_ed25519 --evidence <session folder> \
     --out request.json.sig2
   ```

3. Hand both signatures to the verifier. There is no command for this yet; until there is, the
   delivery is through the API, in any order (the verifier sorts the principals):
   `ApprovalRequest(payload, (sig1, sig2))`, where `payload` is the bytes of `request.json`.

What the verifier does with them:

- It accepts at most `MAX_SIGNATURES` (4) signatures.
- One bad signature rejects the whole request, even if another one is good.
- It needs two distinct principals with the `@security` role. One signature, or the same
  principal twice, is rejected with `two_person_missing`. A request that was accepted records
  `two_person: satisfied`.
- A signature carries no time. The verifier must receive the request, with both signatures,
  inside the validity window of the request, whose maximum is `approval_validity_s` (600
  seconds in `policies/policy.json`). Sign both and hand them over before it expires.

## Who may sign: `allowed_signers`

The engine counts distinct principals, not people. Whoever maintains `allowed_signers` follows
one rule: **one person, one principal**.

- Each person has exactly one principal (`name@operator` or `name@security`) and one key in the
  file. A principal is never shared, and nobody holds two.
- Every change to the file is reviewed by someone other than the person it adds or changes.
- When a person leaves or loses a key, their line is removed before a new key is added.

A persona field, which would let the engine refuse two principals of the same person on a
two-person rung, is proposed for M2 (D19). It is not implemented: until then the rule above is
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
`/etc/bladerunner/signer/config.json`, a file of the immutable ConfigMap `bladerunner-signer`:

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
