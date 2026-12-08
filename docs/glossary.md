# Glossary

| Term | Definition |
|---|---|
| Agent | An autonomous system that executes actions. |
| Agent hunter | A system that detects and neutralizes rogue agents. |
| Sensor | Generates telemetry `Event`s. |
| Detector | Analyzes `Event`s, produces `Verdict`s. |
| Actuator | Executes `Action`s. |
| Orchestrator | Coordinates sensors, detectors, and actuators. |
| Event | Raw telemetry. |
| Verdict | A detector's output. |
| Action | A decision: LOG, ALERT, RESTRICT, ISOLATE, KILL. |
| Severity | INFO, LOW, MEDIUM, HIGH, CRITICAL. |
| observe | Log/alert only. The only mode the v0.1 watcher runs; any other value is refused. |
| enforce | Would allow containment. Disabled in the v0.1 watcher until the policy-engine path exists. |
| ADR | Architecture Decision Record. |
| Sandbox | An isolated environment. |
| Baseline | Learned normal behavior. |
