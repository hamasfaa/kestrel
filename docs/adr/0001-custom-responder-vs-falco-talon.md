# ADR-0001: Custom Python responder instead of Falco Talon

- Status: Accepted
- Date: 2026-11-21
- Related: G2, NFR-QUA-02, NFR-SEC-01

## Context

Falco already has an official response engine, Falco Talon, configured declaratively with rules and "actionners" (for example labeling or terminating pods, creating NetworkPolicies). Kestrel's purpose is a portfolio that shows understanding of the Kubernetes API, system design and secure Python. Talon would deliver the response feature with less code but hide exactly the parts the project is meant to demonstrate.

## Options

1. **Use Falco Talon.** Pros: maintained upstream, less code, faster to a working demo. Cons: the interesting engineering (ordering, idempotence, evidence chain of custody, safeguards, RBAC scoping) is someone else's; little to discuss in an interview beyond configuration.
2. **Write a custom responder (Python, official Kubernetes client).** Pros: every design choice is ours and explainable; tests, typing and threat model cover our own code; behavior can be tailored (UID preconditions, residual policy detection, evidence-before-terminate validation). Cons: more code, more bugs, no upstream maintenance; reinventing parts of Talon.
3. **Talon for actions, custom service for evidence only.** Pros: smaller custom surface. Cons: two systems to coordinate, ordering guarantees across them are hard (evidence must finish before Talon terminates).

## Decision

Option 2. Build the responder. Talon is used only as a comparison in the README and this ADR.

## Consequences

- The README includes a short "Kestrel vs Talon" table so reviewers see the choice was informed: what Talon offers that Kestrel does not (breadth of actionners, outputs, maturity) and what Kestrel does differently (enforced evidence-before-terminate ordering, residual NetworkPolicy detection, UID-pinned writes, dry-run as a sticky multi-layer flag).
- Before writing that table, read the current Talon documentation and cite it; do not describe Talon features from memory.
- We own the security of the responder, hence [threat-model.md](../threat-model.md).
- Production advice in the README: for real clusters, evaluate Talon first.
