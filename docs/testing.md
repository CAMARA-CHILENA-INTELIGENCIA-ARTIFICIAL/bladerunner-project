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

## Coverage

```bash
pytest --cov=src/bladerunner --cov-report=term-missing
```

Thresholds:
- core: >90%
- detectors: >85%
- sensors/actuators: >80%
- global: >80%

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
| suppressions | every `nosec` and secret-allowlist comment in `src/`, `tests/` and `scripts/` follows the format below; `nosec` comments are read with `tokenize` (as bandit reads them), so a `nosec` inside a string is ignored; the secret-allowlist pragma is read on raw lines (as detect-secrets reads them), so one inside a string literal is found and judged by the same rules; a file that cannot be tokenized is `NOT RUN` |
| gate tools | every package pinned in `requirements-gate.txt` is installed at exactly the locked version; any difference fails, and a missing or empty lock, a lock line that is not a `name==version` pin (for example a direct URL) or installed packages that cannot be read are `NOT RUN` |
| secrets | gitleaks scanned the full git history with no leaks; gitleaks scans commits, so uncommitted changes are not covered until committed; where gitleaks is not installed, detect-secrets scanned the tracked files (not the history), and a tracked text file that is not valid UTF-8 or cannot be read makes the check NOT RUN. A shallow clone never passes; with `--require-gitleaks` a missing gitleaks is `NOT RUN` (no fallback) and both tools run, gitleaks over the history and detect-secrets over the tracked files, as two rows that must both pass |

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
  characters. A bare `# nosec` or one without a reason is rejected.
- `# pragma: allowlist secret - <reason>`: same reason rule.
- The `whitelist` and `nextline` forms (`# pragma: whitelist secret`,
  `# pragma: allowlist nextline secret`) are forbidden.
- The control detects whatever bandit and detect-secrets would honour (`# nosecurity`, `#nosec`,
  `# pragma: allowlist-secret`, ...) and rejects every spelling that is not exactly the format above. A
  marker's reason ends at the next `#`, and a comment may hold both markers.
- Directives in non-Python files (for example the workflow YAML) are outside this control.

### Gate lock

`requirements-gate.in` lists the runtime dependencies and the gate tools (not pre-commit).
`requirements-gate.txt` is generated from it, with hashes, for Python 3.10 and later on every
platform. `uv` is only needed to regenerate it, so run it from any environment:

```bash
uv pip compile requirements-gate.in --universal --python-version 3.10 \
  --generate-hashes -o requirements-gate.txt
```

CI (the `test` and `verify` jobs) installs exactly that set, then the project without its
dependencies, then checks consistency. Do the same locally:

```bash
pip install --require-hashes --no-deps -r requirements-gate.txt
pip install --no-deps -e .
pip check
```

The `gate tools` control compares the installed versions with the lock (names normalized
per PEP 503); packages installed but not in the lock are ignored. A lock line with an
environment marker (for example `colorama ; sys_platform == 'win32'`) counts only where its
marker is true, so it is not reported as missing on other platforms. Markers are evaluated
with `packaging`, which the lock pins. Any other line that is not a comment, an option or a
continuation makes the control `NOT RUN` instead of being skipped.

A tool that is missing, crashes with a traceback, times out or checks nothing is `NOT RUN`,
and `NOT RUN` fails the gate: no data is never read as "clean".

## Rules

1. Every feature includes tests.
2. Every bug fix includes a regression test.
3. Use fixtures.
4. Don't delete tests without justification.
