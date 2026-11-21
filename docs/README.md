# Kestrel documentation

Kestrel detects malicious behavior inside Kubernetes containers with Falco and answers it with a graduated, automated response written in Python: notify, label, collect evidence, isolate, terminate. This folder holds the specification the implementation is built against.

## Status

All documents are **v0.1 drafts** written before any code exists. Anything marked `VERIFY` is a technical claim that must be checked against the installed version (`helm show values`, `kubectl explain`, the Falco rules file, library docs) before it is relied on. Owner decisions (`DECISION`) are recorded in the decision log. Both are collected in [risks-and-open-questions.md](risks-and-open-questions.md).

## Reading order

| Document | Answers | Audience |
|---|---|---|
| [product-requirements.md](product-requirements.md) | What are we building, for whom, and how do we know it works? Requirement IDs live here. | Everyone |
| [architecture.md](architecture.md) | Which components exist, where they run, how data flows, what it costs in memory. | Engineers, reviewers |
| [responder-design.md](responder-design.md) | How the Python responder works inside: API, pipeline, actions, safeguards, metrics, code layout. | Responder implementer |
| [policy-reference.md](policy-reference.md) | The policy YAML schema, validation rules and the reference policy for the six scenarios. | Implementer, operators |
| [attack-scenarios.md](attack-scenarios.md) | The six attack scenarios: preconditions, steps, expected detection, expected response, test cases. | Implementer, demo author |
| [threat-model.md](threat-model.md) | STRIDE analysis of the responder itself and the mitigations it requires. | Security reviewers |
| [testing-and-ci.md](testing-and-ci.md) | Test strategy, MTTR benchmark method, CI pipeline and supply chain controls. | Implementer |
| [lab-setup.md](lab-setup.md) | Project-specific steps to bring the lab up: WSL2, k3s, kubeconfig, Falco secrets and install. | Engineers |
| [runbook.md](runbook.md) | How a SOC analyst handles a Kestrel incident. Draft until the responder exists. | SOC analysts |
| [risks-and-open-questions.md](risks-and-open-questions.md) | Risk register, items to verify, decisions pending. | Project owner |
| [project-plan.md](project-plan.md) | Sprints, task backlog with estimates, Definition of Done. | Project owner |
| [adr/](adr/) | Architecture Decision Records. | Everyone |
| [spikes/](spikes/) | Time-boxed experiments and their evidence (for example WSL2 as lab host). | Engineers |

## Conventions

- **MUST / SHOULD / MAY** follow RFC 2119 meaning.
- Requirement IDs: `FR-<area>-NN` (functional), `NFR-<area>-NN` (non-functional). Tests and ADRs reference these IDs.
- Namespaces used throughout: `vuln-app` (target), `attacker` (attack tooling), `kestrel` (responder), `falco`, `monitoring`, `kube-system`.
- Label and annotation prefix: `kestrel.io/`.
- Numbers in these documents are either requirements, budgets, or proposed targets, and are labeled as such. Measured results go into the README only after the benchmark runs.

## Not in this folder yet

- Final README, demo script, CV bullets, interview questions. These depend on measured results.
