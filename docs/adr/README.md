# Architecture Decision Records

Format: lightweight MADR. One decision per file, numbered, never renumbered. A superseded ADR stays in place with status `Superseded by ADR-NNNN`.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-custom-responder-vs-falco-talon.md) | Custom Python responder instead of Falco Talon | Accepted |
| [0002](0002-graduated-response-isolate-before-terminate.md) | Graduated response: isolate before terminate | Proposed |
| [0003](0003-k3s-for-lab-kind-for-ci.md) | k3s for the lab, kind for CI | Accepted |
| [0004](0004-concurrency-model.md) | Concurrency model: async intake, threaded sync Kubernetes client | Proposed |
| [0005](0005-quarantine-under-additive-networkpolicy.md) | Quarantine under additive NetworkPolicy | Proposed |
| [0006](0006-container-base-image.md) | Container base image for the responder | Proposed |

`Accepted` items come straight from the project brief. `Proposed` items wait for the owner's approval (see [../risks-and-open-questions.md](../risks-and-open-questions.md) section 3).

## Template

```markdown
# ADR-NNNN: <title>

- Status: Proposed | Accepted | Superseded by ADR-NNNN
- Date: YYYY-MM-DD
- Related: FR-..., NFR-..., ADR-...

## Context
What forces are at play. Facts, constraints, what we know and what we do not.

## Options
1. Option A: summary. Pros. Cons.
2. Option B: ...

## Decision
The option chosen, in one or two sentences.

## Consequences
What becomes easier, what becomes harder, what we must now do or document.
```
