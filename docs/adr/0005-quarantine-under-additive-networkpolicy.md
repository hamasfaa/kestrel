# ADR-0005: Quarantine under additive NetworkPolicy

- Status: Accepted (2026-11-21, owner approval, see decision log in ../risks-and-open-questions.md)
- Date: 2026-11-21
- Related: FR-ACT-03, FR-ACT-08, R-01, R-07

## Context

Kubernetes NetworkPolicy is additive: once any policy selects a pod for a direction, the allowed traffic is the union of all policies that select it. A deny-all quarantine policy cannot cancel an allow rule from another policy that also selects the pod. So "create a deny-all policy for quarantined pods" alone does not guarantee isolation in a namespace that already has allow policies.

k3s enforces NetworkPolicy with kube-router. Standard NetworkPolicy has no explicit deny and no priority. AdminNetworkPolicy and Cilium policies do, but are out of scope for v1 (stretch goal).

A second problem: if the generic `label` action applied the quarantine label, any "flag only" response would isolate the pod in namespaces where the quarantine policy already exists.

## Options

1. **Deny-all policy only.** Simple. Silently incomplete when other policies allow traffic.
2. **Deny-all + modify other policies** (add `kestrel.io/quarantine NotIn [true]` to their selectors). Effective, but the responder edits objects it does not own, needs `patch` on NetworkPolicies, and a bug could open or close traffic for healthy pods.
3. **Deny-all + detach the pod's labels + residual check.** Move the pod out of every label-based selector by removing its workload labels (saved in an annotation), add the quarantine label, then evaluate every remaining policy in the namespace against the new labels and report `partial` if anything still allows traffic (for example `podSelector: {}`).
4. **Explicit deny with Cilium or AdminNetworkPolicy.** Correct by construction. Requires a different CNI or a controller that implements ANP. Out of scope.

## Decision

Option 3, with separate labels:

- `kestrel.io/flagged=true` is set by `label`. No policy selects it.
- `kestrel.io/quarantine=true` is set only by `isolate`. `kestrel-quarantine` selects it with empty Ingress and Egress.

Detaching is configurable (`defaults.isolate.detach`, default `true`).

## Consequences

- Detaching removes the pod from Service endpoints and from its ReplicaSet. The ReplicaSet creates a clean replacement, so isolation does not cost availability, and a later `terminate` deletes an orphan without triggering another replacement.
- Requires `networkpolicies list` (to run the residual check) in addition to the brief's `get, create`. No `patch` or `delete` on NetworkPolicies.
- The responder needs a small label-selector evaluator (`matchLabels`, `matchExpressions` with `In`, `NotIn`, `Exists`, `DoesNotExist`), unit-tested against the Kubernetes semantics.
- Policies that select pods by namespace only (for example an empty `podSelector`) cannot be escaped by label changes; these produce `partial`, a Warning Event and a Discord notice. With `onPartial: terminate`, the incident escalates to termination after evidence.
- Established connections may survive regardless of policy (conntrack). Measured by TC-ISO-02 and documented in README limitations; this is why high-confidence policies end with `terminate`.
- Releasing a pod (runbook section 7) must restore labels, which re-attaches it to the ReplicaSet and triggers a scale-down. The runbook recommends deleting the isolated pod instead.
