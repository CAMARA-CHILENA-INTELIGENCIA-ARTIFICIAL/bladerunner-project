# Bladerunner — Open Source Agent Hunter

[![CI](https://github.com/CAMARA-CHILENA-INTELIGENCIA-ARTIFICIAL/bladerunner-project/actions/workflows/ci.yml/badge.svg)](https://github.com/CAMARA-CHILENA-INTELIGENCIA-ARTIFICIAL/bladerunner-project/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![Code style: ruff](https://img.shields.io/badge/code%20style-ruff-261230.svg)](https://github.com/astral-sh/ruff)

**Bladerunner** is an open source framework to **detect, contain, and neutralize rogue autonomous agents** — LLM agents, automation bots, RL agents — without needing to inspect their internal code. It works as an "agent hunter": it observes external behavior, judges whether it is anomalous, and applies graduated countermeasures, up to termination.

> **Bladerunner is defensive by design.** It only acts within infrastructure you control, and it never performs offensive actions against third parties.

> **Project status.** The code in this repository is the v0.1 host-level MVP: it watches one process and maps severity to actions automatically. The target design is different — an on-demand incident-response kit for agents on Kubernetes, where a model only proposes, a deterministic policy decides, and **a human signs anything irreversible** ([ADR-007](docs/decisions.md), accepted). The sections below describe v0.1; see the [roadmap](docs/roadmap.md) and [TASKS.md](TASKS.md) for what is being built. The v0.1 `enforce` mode is disabled: the watcher only observes, until containment goes through the policy engine.

---

## Why Bladerunner

As autonomous agents proliferate — LLMs with tool access, automation bots, reinforcement-learning agents — so does the risk of unforeseen behavior: data exfiltration, privilege escalation, resource abuse, or an agent that simply stops responding to shutdown signals. Bladerunner provides a monitoring and containment layer that sits outside the agent itself, so it keeps working even if the agent is compromised, misaligned, or unresponsive.

## Key features

- **Black-box observation** — monitors process-level signals (CPU, open connections, file handles) without requiring access to the agent's source code or model weights.
- **Pluggable detection** — rule-based thresholds and statistical anomaly detection (z-score) out of the box; both a `Sensor` and `Detector` are extension points.
- **Graduated response** — the v0.1 actions escalate from `LOG` → `ALERT` → `RESTRICT` → `ISOLATE` → `KILL` based on severity; the new policy engine moves one rung at a time and asks for a human signature before anything irreversible.
- **Observe by default** — the v0.1 watcher runs in `observe` mode only: `enforce` is disabled until the policy-engine path exists.
- **Human in the loop** — `observe` mode downgrades destructive actions to alerts, and the policy engine needs a signed approval for rungs 3 and 4.
- **Auditable by default** — every event, verdict, and action is logged for after-the-fact review.

## Architecture

Four decoupled layers connected by an event stream:

```
[Target agent] --telemetry--> [Sensor] --Event--> [Detector] --Verdict--> [Orchestrator] --Action--> [Actuator]
                                                                                |
                                                                        [Dashboard / Logs]
```

| Layer | Responsibility | MVP implementation |
|---|---|---|
| Sensor | Emits `Event`s from raw telemetry | `ProcessSensor` (via `psutil`) |
| Detector | Turns `Event`s into `Verdict`s | `RuleBasedDetector`, `AnomalyDetector` |
| Orchestrator | Aggregates verdicts, decides the `Action` | `Orchestrator` |
| Actuator | Executes the `Action` | `LogOnlyActuator`, `ProcessKillerActuator` |

### Severity → action mapping

| Severity | Action (v0.1 mapping) |
|---|---|
| INFO / LOW | LOG |
| MEDIUM | ALERT |
| HIGH | ISOLATE |
| CRITICAL | KILL |

`ISOLATE` and `KILL` are always downgraded to `ALERT`: the `enforce` mode that used to carry them out is disabled, so nothing destructive happens.

### Policy engine

The policy engine (`bladerunner.policy`) is the only path from a proposal to an actuator. It is deterministic: it checks the proposal, the session scope, the namespace allow-list and the thresholds, and decides which rung is eligible. Rungs go up one at a time (a signed, justified skip is the only exception), `observe` only proposes, and rungs 3 and 4 need a corroborating verdict and a human signature. Policies, the allow-list, the signers and the thresholds live under `policies/`. The actuators for rungs 1 to 4 are not built yet (TASK-016 and TASK-018). See [docs/architecture.md](docs/architecture.md#policy-engine).

## Quickstart

```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

### Run the demo

Spins up a simulated rogue agent and watches Bladerunner detect it end to end, in `observe` mode (it alerts, and nothing is killed):

```bash
python examples/run_demo.py
```

### Run the hunt session demo

Opens a hunt session in observe mode, closes it by TTL (on a manual clock, so it finishes at
once), then verifies the evidence it wrote and shows that a changed copy is detected. It needs no
cluster. Evidence goes to `evidence/` in the current directory.

```bash
python examples/hunt_session_demo.py
```

### Run the signed approval demo

Opens an `enforce` session on a stand-in agent and climbs the containment ladder with the policy
engine: rungs 1 and 2 run by policy, rung 3 is refused without a signature and runs after
`bladerunner approve` signs it, and the same signature cannot be used twice. It then seals the
evidence, checks it, and shows that a changed copy is detected. Every actuator is a spy, the
operator key is made by `ssh-keygen` in a temporary folder, and no cluster or network is needed.

```bash
python examples/signed_approval_demo.py
```

### Sign an approval

An irreversible containment step needs a human signature. Sign a canonical approval request with
an SSH key (`ssh-keygen` from OpenSSH 8.2 or later must be installed: it needs
`-Y find-principals`). Its path is fixed per OS and never looked up on `PATH`:
`/usr/bin/ssh-keygen` on Linux and macOS, `System32\OpenSSH\ssh-keygen.exe` under the Windows
directory on Windows; a deployment may set another absolute path with
`bladerunner.approval.sshsig.configure`. It must be owned by root and not writable by others,
nor any directory above it (POSIX), or lie under the Windows directory with no link or junction
in its path (Windows); otherwise
nothing is signed or accepted (`signer_tool_untrusted`):

```bash
bladerunner approve request.json --key ~/.ssh/id_ed25519 --evidence <session folder>
```

It prints what is being signed and writes `request.json.sig`. For a proposal it reads the session
folder given with `--evidence`, shows each verdict the proposer cites (detector, verdict, evidence
references, and whether one of the engine's detectors wrote it), and refuses to sign if they do not match the request's `corroborations_sha256`. How
the request is built and verified is in
[docs/architecture.md](docs/architecture.md#signed-approval). Rung 4 needs two
signatures: see [Rung 4: two signatures](docs/operators.md#rung-4-two-signatures). The policy engine
executes an approved action only through an actuator, and none exists yet for rungs 3 and 4.

### Watch a real process

```bash
python -m bladerunner.cli watch <PID> --agent-id my-agent --mode observe --interval 1.0
```

- `--mode observe` (default) only logs and alerts.
- `--mode enforce` is disabled and fails: it returns once the policy-engine path exists. Any other mode is refused as unknown.

## Documentation

| Doc | Purpose |
|---|---|
| [MASTER_WORKFLOW.md](MASTER_WORKFLOW.md) | Single entry point: project map, dev workflow, conventions |
| [docs/architecture.md](docs/architecture.md) | Full system design |
| [docs/deployment.md](docs/deployment.md) | Local, Docker, Kubernetes, and production deployment |
| [docs/roadmap.md](docs/roadmap.md) | Where the project is headed |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to contribute |
| [SECURITY.md](SECURITY.md) | Reporting vulnerabilities |
| [AGENTS.md](AGENTS.md) | Guide for AI coding agents working in this repo |
| [TASKS.md](TASKS.md) | Live backlog — see "Current task" |
| [DEFINITION_OF_DONE.md](DEFINITION_OF_DONE.md) | Acceptance criteria for a task to be considered done |

If you're an AI agent contributing to this repo, start with [docs/agent_workflow.md](docs/agent_workflow.md).

## Development

```bash
make install-dev        # Install with dev dependencies
make pre-commit-install  # Install pre-commit hooks
make verify              # Verification gate (required before a pull request)
make lint                # Ruff
make test-cov            # Tests with coverage
make demo                # Run the end-to-end demo
make help                 # See all available commands
```

## Project structure

```
src/bladerunner/
├── core/       → base classes, event bus, orchestrator
├── hunt/       → hunt sessions (ADR-007)
├── approval/   → signed human approval
├── policy/     → deterministic policy engine and policies as code
├── sensors/    → telemetry sensors (process, …)
├── detectors/  → rule-based and anomaly detectors
├── actuators/  → response actions (log, kill, …)
├── api/        → REST API
└── cli.py      → command-line interface
```

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) and [GOVERNANCE.md](GOVERNANCE.md) before opening a PR, and check [TASKS.md](TASKS.md) for open work.

## Security

Please **do not** open a public issue for security vulnerabilities. See [SECURITY.md](SECURITY.md) for the responsible disclosure process.

## License

Apache 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Author and citation

Bladerunner was created and is maintained by **Marcelo Báez Cerda**
([@W4llker](https://github.com/W4llker)).

If you use Bladerunner in research or in a product, please keep the
[NOTICE](NOTICE) file in your distribution, as required by the Apache 2.0
license, and cite the project using [CITATION.cff](CITATION.cff) (GitHub's
"Cite this repository" button).
