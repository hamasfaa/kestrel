# ADR-0002: Graduated response, isolate before terminate

- Status: Accepted (2026-11-21, owner approval, see decision log in ../risks-and-open-questions.md)
- Date: 2026-11-21
- Related: G3, FR-ACT-03..05, FR-POL-04, [policy-reference.md](../policy-reference.md) section 4.1

## Context

Two failure modes pull in opposite directions. Leaving a compromised pod running gives the attacker time. Killing it immediately destroys runtime evidence and, on a false positive, takes down a healthy workload. Scenarios also differ: an interactive shell may be an admin, a reverse shell almost never is.

Within a single incident there is a second question: should evidence be collected before or after isolation? The brief's example orders `label, collect_evidence, isolate, terminate`.

## Options

1. **Terminate on detection.** Fastest removal. Loses logs of the running container (only `--previous` survives on restart, and not at all for a deleted pod), no chance to investigate, high cost of false positives.
2. **Isolate only.** Keeps evidence and the pod. The attacker may keep an established session (R-01), and the compromised process keeps running.
3. **Graduated per policy: flag, isolate, collect evidence, terminate; tier chosen per rule.** Low-confidence detections get flag + notify; credential access and recon get containment + evidence; active attacker sessions and drift get the full chain.

For ordering inside the full chain:

- **3a. Evidence then isolate** (brief's example): pod spec is captured before any label change. Attacker keeps network access for the duration of evidence collection (log reads, event list, file writes).
- **3b. Isolate then evidence:** shorter time to containment. Evidence captures the pod after label changes, but original labels are preserved in an annotation that `pod.json` includes.

## Decision

Option 3 with ordering 3b: `label, isolate, collect_evidence, terminate, notify`. The only ordering enforced by validation is "`terminate` requires a successful `collect_evidence` earlier in the list". Isolation is not destructive to the evidence Kestrel collects (API objects and logs), so it does not need to wait.

## Consequences

- Headline metric is **time to containment** (isolate completion minus event time), reported next to time to termination.
- `pod.json` shows detached labels; the runbook explains `kestrel.io/original-labels`.
- If the owner prefers the brief's order, only the reference policy changes; the engine supports both.
- Termination of a Deployment-owned pod does not fix the root cause (the replacement runs the same image). Stated in README and runbook.
