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
two principals belong to the same human (see `SECURITY.md`).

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
