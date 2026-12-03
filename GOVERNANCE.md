# Governance

Bladerunner is an open source project (Apache 2.0) sponsored by the Chilean
Chamber of Artificial Intelligence (CCHIA). The project builds and audits
the tool; **each adopting organization operates it on its own
infrastructure**. Neither the project nor CCHIA runs hunts on third
parties' systems.

> Status: the commission roles below follow the proposal submitted to the
> CCHIA Board in October 2026 and take full effect once the Board approves
> it. Until then the lead maintainer decides, applying the same rules.

## Project roles

| Body | Role | Responsible for | Does not decide |
|---|---|---|---|
| R&D&I commission | Owner and executor | Roadmap, architecture, development, hunter model, arena, releases, repository maintenance, technical team | Its own validation, the license |
| Security and Governance commission | Independent control | Security and regulatory requirements, audit of the threat model, phase gates, validation of default policies and evidence retention, the CCHIA Security Compiler | Architecture, development priorities |
| Open Source commission | Open structure | License and compliance (Apache 2.0, DCO), repository structure, contribution guide, code of conduct, vulnerability disclosure policy, release process, community | Technical content, security criteria |
| Adopting organization | Operator | Running the tool on its infrastructure, its own policies and signers, signing containment and termination | Project code or project defaults |

## Who decides what

| Decision | Decides | Proposes / is consulted |
|---|---|---|
| Architecture and roadmap (ADRs) | R&D&I | Security and Governance |
| Moving from one phase to the next | Security and Governance (auditor) | R&D&I |
| Default policies (automatic actions, evidence retention) | Security and Governance validates | R&D&I proposes; legal counsel |
| License, contributions, publishing a release | Open Source | R&D&I, Security and Governance |
| Handling a reported vulnerability | R&D&I fixes; Open Source coordinates disclosure | Security and Governance |
| Changes to the CCHIA Security Compiler | Security and Governance | R&D&I |
| Disagreements between commissions | CCHIA Board | One representative per commission |

Whoever builds the tool does not validate it: the auditor does not take
part in development and does not maintain the code.

## Day-to-day decisions

- Minor changes: consensus on the PR.
- Architectural changes: ADR in `docs/decisions.md` (`proposed` →
  `accepted`) before implementing.
- Policies, namespace allow-list, signers and thresholds are code under
  `policies/` and change only through reviewed PRs.

## Maintainers

- Marcelo Báez Cerda ([@W4llker](https://github.com/W4llker)) — founder and lead maintainer

Project direction: Marcelo Báez Cerda and Julio Hofflinger. R&D&I
commission lead: Luis San Martín.

## Intellectual property

Copyright belongs to Marcelo Báez Cerda and the contributors; CCHIA is the
institutional sponsor. Contributions are accepted under Apache 2.0 with a
DCO sign-off (see `CONTRIBUTING.md`).

## How to become a maintainer

Sustained contributions for at least 3 months, reviewing other people's
PRs, and nomination by an existing maintainer.
