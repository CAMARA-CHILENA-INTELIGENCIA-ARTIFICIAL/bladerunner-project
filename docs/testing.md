# Testing strategy

## Stack

- pytest
- pytest-cov (minimum 80%)
- unittest.mock

## Conventions

- `tests/test_<module>.py`
- `test_<behavior>`
- Arrange–Act–Assert

## Async tests

`async def` directly (`auto` mode in pyproject).

## Shared fixtures (conftest.py)

`normal_event` and `anomalous_event` events.

## Categories

- Unit: `tests/test_*.py`
- Integration: `tests/integration/`
- E2E: `tests/e2e/`
- Regression: `tests/regression/`

## Signing on kind

`deploy/kind/up.sh` makes one test key, `.tools/kind-bladerunner/signer/id_ed25519` (git-ignored,
owner-only), and adds its public half as `kind-operator@operator` to a copy of `allowed_signers`
that goes to the cluster. `policies/` is never written. The principal is an operator, so it holds
`extend_ttl` and `promote_enforce`. An integration test signs with `Cluster.sign(payload)`
(`ssh-keygen -Y sign` by the fixed path the project uses; the CRLF Windows adds to the armor is
removed), runs `bladerunner-ctl ... --request` in the controller pod, signs the printed bytes and
sends them back with `Cluster.exec_stdin` (`kubectl exec -i`, bytes as they are) to
`... --signed`. `Cluster.new_key` makes a key no signers file lists, for the refusal tests.

## Coverage

```bash
pytest --cov=src/bladerunner --cov-report=term-missing
```

Thresholds:
- core: >90%
- detectors: >85%
- sensors/actuators: >80%
- global: >80%

## Integration and the cluster demo

`python scripts/verify.py --integration-only` (the CI `integration` job) runs the integration
tests against `kind-bladerunner`, judged as the gate judges them, then those that end the engine as
an `engine death` row of their own (`tests/integration/test_engine_death_kind.py`: one after the
other, up to 40 minutes, since the kubelet waits longer after each death), and then the cluster demo
(`scripts/cluster_demo.py --require-cluster`) and the arena's (`examples/arena_demo.md`, judged by
its sealed evidence; alone with `--arena-only`) in the `demo` row. The integration row has up to 120
minutes, and the CI job 240. The demo runs last, in the whole gate with `--require-integration` too,
because its emergency-shutdown runbook scales the control plane to 0 and back, and the arena's demo
takes the arena down. The detectors' tests mount the arena themselves (`deploy/kind/arena.sh up`,
and down when their module ends): `test_arena_kind.py` runs before them and takes it down. A `NOT RUN` row in either
fails the job, and the gate with `--require-integration`. `tests/integration/test_without_a_policy_binding_kind.py` deletes one admission
policy binding at a time and restores it; its name sorts after every other module, so it runs
last.

CCHIA is off in that deployment. The kind tests that need it on are two more groups, which
the gate neither runs nor counts. Asked for on a deployment with CCHIA off they fail, they are
never skipped. In this order:

| Group | Deployment | Command |
|---|---|---|
| Default, CCHIA off (the gate) | `bash deploy/kind/up.sh` | `python scripts/verify.py --integration-only`, or `python -m pytest -m integration` |
| The engine's deaths (the gate), after the default ones | the same | `python -m pytest -m engine_death` |
| CCHIA on | `CCHIA=on bash deploy/kind/up.sh` | `python -m pytest -m cchia_on -s` |
| From on to off | the same, left on | `python -m pytest -m cchia_turn_off` |

The second prints two measurements (`-s`). The third runs `up.sh` itself and leaves CCHIA off. They
need CCHIA's virtual environment (`python scripts/cchia_env.py`) and the submodule.

The integration tests signal a pod sensor from a forked child of the `kubectl exec`, after the
exec has ended: the sensor is its container's main process, and when it dies the runtime kills
every process left in that container, an exec included (exit 137).

On Linux or WSL the scripts take `.venv/bin/python`, or `python3`; `.venv/Scripts/python.exe` is
taken only in Git Bash on Windows (`deploy/kind/lib.sh`). On WSL over the Windows checkout, `.venv`
is the Windows venv, so make a Linux one and point `PYTHON` at it. Docker Desktop with WSL
integration serves the same cluster to both sides, and `.tools/linux` and `.tools/win` hold each
OS's pinned `kind` and `kubectl`:

```bash
cd /mnt/c/<path>/bladerunner-project
python3 -m venv .venv-linux && .venv-linux/bin/pip install -e .
export PYTHON="$PWD/.venv-linux/bin/python"
bash deploy/kind/up.sh
"$PYTHON" scripts/cluster_demo.py --require-cluster
```

## Verification gate

`python scripts/verify.py [--report <path.md>] [--require-gitleaks]` (`make verify`) is the single entry point
that CI runs as the `verify` job. Pytest runs once, with `--cov=bladerunner --cov-branch`.

| Check | Passes when |
|---|---|
| ruff, ruff format, mypy | exit 0 on at least one Python file |
| pytest | at least one test executed, none failed |
| coverage | each package in `GATED_PACKAGES` has >= 90 % of lines and of branches; all other code is at or above `LEGACY_COVERAGE_FLOOR` (combined lines and branches), which only goes up |
| hypothesis | at least one property test (`*_properties` modules) executed, none failed |
| demo | `examples/hunt_session_demo.py` exits 0 in a temporary folder and prints its two results, `INTACT` and then `TAMPERED`; it exits 1 if it fails, and it leaves nothing in the repository |
| bandit, pip-audit | a complete report with no findings; bandit scans `src` at every severity (no `-ll`) and its detail reports the `nosec` and `skipped_tests` counts |
| suppressions | every `nosec` comment in a tracked `.py` file and every secret allow marker in any tracked file follows the format below; `nosec` comments are read with `tokenize` and bandit's own parser (as bandit reads them), so a `nosec` inside a string is ignored; the secret-allowlist pragma and the gitleaks inline marker are read on raw lines (as detect-secrets and gitleaks read them), so one inside a string literal is found and judged by the same rules; a file that cannot be read as UTF-8 text or tokenized, a failed `git ls-files`, or a missing bandit or detect-secrets is `NOT RUN` |
| gate tools | every package pinned in `requirements-gate.txt` is installed at exactly the locked version; any difference fails, and a missing or empty lock, a lock line that is not a `name==version` pin (for example a direct URL) or installed packages that cannot be read are `NOT RUN` |
| secrets | gitleaks scanned the full git history with no leaks, with its default rules and `--ignore-gitleaks-allow`; a `.gitleaks.toml` or `.gitleaksignore` in the repository root, a `.gitleaksignore` in the working directory, or `GITLEAKS_CONFIG` / `GITLEAKS_CONFIG_TOML` in the environment would change what gitleaks reports, so any of them makes the gitleaks row `NOT RUN` without running it; gitleaks scans commits, so uncommitted changes are not covered until committed; where gitleaks is not installed, detect-secrets scanned the tracked files (not the history), and a tracked text file that is not valid UTF-8 or cannot be read makes the check NOT RUN. A shallow clone never passes; with `--require-gitleaks` a missing gitleaks is `NOT RUN` (no fallback) and both tools run, gitleaks over the history and detect-secrets over the tracked files, as two rows that must both pass |

CI runs `verify.py --require-gitleaks`. It first downloads gitleaks 8.30.1 (linux x64) from
the official release and checks the archive against the sha256 pinned in the workflow; a
mismatch stops the job. Locally the flag is optional: without it the gate uses gitleaks when
installed and falls back to detect-secrets otherwise.

### Suppression format

A suppression names what it silences and why. Anything else fails the `suppressions` control:

```python
subprocess.run(argv)  # nosec B603 - fixed argv, no shell
KEY = "xxxxx"  # pragma: allowlist secret - dummy value, not a credential
```

- `# nosec Bnnn[, Bnnn] - <reason>`: at least one bandit code, then a reason of 10 or more
  characters. A bare `# nosec` or one without a reason is rejected. The comment is also read
  with bandit's own parser, and the tests it silences must be exactly the declared codes:
  bandit reads every word up to the next `#` as a test code or name, so a reason that names
  another code, a plugin (`assert_used`) or a blacklisted call (`random`) fails, and so do
  codes joined without a space after the comma and codes bandit does not know (which bandit
  reads as a blanket `nosec`).
- `# pragma: allowlist secret - <reason>`: same reason rule, and the pragma must follow `# `.
- The allowlist pragma with `whitelist` or `nextline` is forbidden, and so is the gitleaks
  inline allow marker in any spelling (the gate runs gitleaks with `--ignore-gitleaks-allow`).
- The control finds whatever bandit and detect-secrets would honour (`# nosecurity`, `#nosec`,
  the pragma after `//`, `/*`, `'`, `--` or `<!--`, with a hyphen instead of a space, ...) and
  rejects every spelling that is not exactly the format above. Each line is also checked with
  detect-secrets' own allowlist regexes, so a form it honours is never missed. A marker's
  reason ends at the next `#`, and a comment may hold both markers.
- Scope: every git-tracked file. `nosec` is read in `.py` files only, with `tokenize`; the
  allowlist pragma and the gitleaks marker are read on every raw line of every file (Markdown,
  YAML, ...), inside string literals too. A known binary type is skipped, as the detect-secrets
  scan skips it; any other file that is not UTF-8 text, or holds a NUL byte, is `NOT RUN`.

### Gate lock

`requirements-gate.in` lists the runtime dependencies, the gate tools (the `dev` extra
without pre-commit) and the build backend (`[build-system] requires`: setuptools and wheel);
tests keep each block equal to `pyproject.toml`. `requirements-gate.txt` is generated from it,
with hashes, for Python 3.11 and later on every platform (the gate runs on 3.11 in CI; the package itself supports 3.10); uv keeps pip, setuptools and wheel in
the output by default, so no extra flag is needed. `uv` is only needed to regenerate it, so run
it from any environment:

```bash
uv pip compile requirements-gate.in --universal --python-version 3.11 \
  --generate-hashes -o requirements-gate.txt
```

CI (the `test` and `verify` jobs) installs exactly that set, pip, setuptools and wheel
included, so nothing is installed without a hash; it does not upgrade pip first. It then
installs the project without its dependencies and without build isolation, so the build uses
the locked setuptools and wheel instead of downloading them, and checks consistency. Do the
same locally:

```bash
pip install --require-hashes --no-deps -r requirements-gate.txt
pip install --no-deps --no-build-isolation -e .
pip check
```

The `gate tools` control compares the installed versions with the lock (names normalized
per PEP 503); packages installed but not in the lock are ignored. A lock line with an
environment marker (for example `colorama ; sys_platform == 'win32'`) counts only where its
marker is true, so it is not reported as missing on other platforms. Markers are evaluated
with `packaging`, which the lock pins. Any other line that is not a comment, an option or a
continuation makes the control `NOT RUN` instead of being skipped, and so does an option that
pulls in other requirements or an editable install (`-r`, `-c`, `-e` and their long forms);
options such as `--hash` and `--index-url` are allowed. An indented line is read like any
other, as pip reads it.

A tool that is missing, crashes with a traceback, times out or checks nothing is `NOT RUN`,
and `NOT RUN` fails the gate: no data is never read as "clean".

## Rules

1. Every feature includes tests.
2. Every bug fix includes a regression test.
3. Use fixtures.
4. Don't delete tests without justification.
