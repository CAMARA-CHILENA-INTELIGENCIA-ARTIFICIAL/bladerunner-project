# Contributing to Bladerunner

Thanks for your interest!

## How to contribute

1. Read AGENTS.md, MASTER_WORKFLOW.md, and CONTRIBUTING.md.
2. Find or open an issue describing the change.
3. Fork the repo, branch: `git checkout -b feat/my-contribution`.
4. Implement following docs/plugins.md.
5. Write tests following docs/testing.md.
6. Add an entry to CHANGELOG.md under [Unreleased].
7. Run `python scripts/verify.py` (the same checks CI runs).
8. Commit using Conventional Commits, signing off every commit (`git commit -s`, see below).
9. Push to your fork and open a Pull Request.

## Developer Certificate of Origin (DCO)

Every commit must be signed off to certify that you wrote the contribution or
otherwise have the right to submit it under the project's license, as defined
in the [Developer Certificate of Origin 1.1](https://developercertificate.org/).

Sign off by adding the `-s` flag:

```bash
git commit -s -m "feat(task-NNN): short description"
```

This appends a line like the following to your commit message, using your
`user.name` and `user.email` from git:

```
Signed-off-by: Your Name <your.email@example.com>
```

Commits without a valid `Signed-off-by` line will not be merged. If you forgot
to sign off, amend with `git commit --amend -s` (or
`git rebase --signoff main` for several commits) and force-push to your branch.

## License of contributions

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE), and that the project's copyright and
attribution notices (see [NOTICE](NOTICE)) remain in place. You keep the
copyright on your own contributions.

## Code style

- Python 3.10+.
- `ruff format` and `ruff check`.
- Typing on public functions.

## Test coverage

- Core: >90%
- Detectors: >85%
- Sensors/Actuators: >80%
- Global: >80%

PRs that lower coverage will be rejected.

### Verification gate

`python scripts/verify.py` (or `make verify`) runs ruff, ruff format, mypy, pytest with
coverage, the hypothesis property tests, bandit, pip-audit, a secrets scan and the local
hunt session demo, and CI runs it as the `verify` job. It is fail-closed: a check passes
only with proof that the tool did its work, and a tool that is missing, crashes, times out
or scans nothing is reported as `NOT RUN`, which fails the gate just like a finding.
Pass `--report <path.md>` to also write the results as a Markdown table. The secrets scan
refuses shallow clones (use `fetch-depth: 0` in CI).
gitleaks scans commits, so uncommitted changes are not covered until they are committed.
When a check is not PASS, the gate prints what is needed to diagnose it (a bounded output
tail, or file, line and rule for findings; never a secret value).

## Review process

`main` is protected: changes only land through a pull request, never by a
direct push.

1. **Required checks** (all must pass before merging):

   | Check | Workflow | What it verifies |
   |---|---|---|
   | `test` | CI | `ruff check` and the test suite |
   | `DCO` | CI | Every commit has a `Signed-off-by` line for its author's email |
   | `codeql (python)`, `codeql (actions)` | CodeQL | Static security analysis of the code and the workflows |
   | `dependency-review` | Security | No new dependency with a known vulnerability (moderate or higher) |
   | `secrets` | Security | No leaked credentials in the pushed commits |
   | `verify` | CI | The verification gate (`scripts/verify.py`) |

2. **Claude review** (advisory, on demand): a maintainer adds the label
   `claude-review` to a pull request when an automated review is worth it
   (security-sensitive code, a task closing a phase). It comments against the
   project principles, security and the task's acceptance criteria. It never
   approves or blocks; when it runs, Critical findings must be fixed or
   answered before merging.
3. **Maintainer review:** the code owners in `.github/CODEOWNERS` are
   requested automatically. All review conversations must be resolved.
4. **Merge** by a maintainer once every check is green.

Dependabot opens weekly pull requests for Python dependencies and GitHub
Actions, which are pinned to commit SHAs.

## Working with AI agents

AI-assisted contributions are welcome and follow the same rules. Agents
read [AGENTS.md](AGENTS.md) and [docs/agent_workflow.md](docs/agent_workflow.md):
work in short phases with an approved design, one task per pull request,
test-first, independent reviews and verifiable evidence before anything is
declared done. Local agent context (`.ai/`, `CLAUDE.local.md`) is private
and gitignored; never commit it.

## Code of conduct

See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
