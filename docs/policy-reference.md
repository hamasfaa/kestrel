# Policy Reference

Version 0.1 (draft). Implements FR-POL-01..04.

## 1. Where the policy lives

A single YAML document, key `policy.yaml` in ConfigMap `kestrel-policy` (namespace `kestrel`), mounted read-only at `/etc/kestrel/policy.yaml`. Changes apply on pod restart (the Helm chart triggers it with a checksum annotation).

## 2. Schema

```yaml
apiVersion: kestrel.io/v1alpha1     # required, exact value
kind: ResponsePolicy                # required, exact value
defaults:
  dryRun: true                      # bool, default true
  dedupWindow: 60s                  # duration: <int>(ms|s|m), 1s..1h
  protectedNamespaces: [...]        # list[str]; mandatory floor is always added
  rateLimit:
    capacity: 10                    # int >= 1
    refillPerMinute: 10             # int >= 1
  isolate:
    detach: true                    # strip workload labels on isolate (ADR-0005)
    onPartial: continue             # continue | terminate (see 4.3)
  evidence:
    maxLogBytes: 5Mi                # per container log
    maxTotalBytes: 50Mi             # per incident
    timeout: 30s
rules:                              # evaluated top to bottom, first match wins
  - name: <string>                  # unique, DNS-1123 label; used in metrics and audit
    description: <string>           # optional
    match:                          # at least one criterion required
      rules: [<falco rule name>]    # exact, case-sensitive
      tags: [<tag>]                 # event has ANY of these tags
      minPriority: <priority>       # Emergency..Debug, case-insensitive
    actions: [<action>, ...]        # 1..5 entries, no duplicates
    dryRun: true                    # optional; can only force dry-run on
```

Pydantic models use `extra="forbid"` so a typo such as `dryrun` is a startup error, not a silently ignored field.

Valid actions: `notify`, `label`, `isolate`, `collect_evidence`, `terminate`.

## 3. Matching semantics

- Criteria inside one `match` are combined with **AND**.
- `rules`: the event's rule name equals one of the entries.
- `tags`: the event's tag list shares at least one entry with this list.
- `minPriority`: the event's priority is greater than or equal to this value. Order: Debug < Informational < Notice < Warning < Error < Critical < Alert < Emergency.
- Policy rules are checked in file order. The first match is used and the rest are skipped. Order specific rules (by rule name) before broad ones (by tag or priority).
- No match: the event is audited with `no_policy_match` and counted. No action runs.

Matching by rule name is preferred. Priorities of upstream rules can change between Falco releases; names change less often, and a renamed rule fails loudly in the scenario tests instead of quietly shifting to a different response tier.

## 4. Validation rules (load-time)

The responder refuses to start, and readiness stays red, if any of these fail.

| # | Rule | Reason |
|---|---|---|
| V1 | `apiVersion` and `kind` exact. | Prevents loading an unrelated file. |
| V2 | `rules[*].name` unique. | Names are metric label values and audit keys. |
| V3 | Each `match` has at least one criterion. | An empty match would catch everything. |
| V4 | `terminate` appears only after `collect_evidence` in the same list. | Evidence before destruction (G3). |
| V5 | No duplicate actions in one list. | Idempotence is per action; duplicates are always a mistake. |
| V6 | `protectedNamespaces` entries are valid namespace names. | Typos would leave the intended namespace unprotected. The mandatory floor is still added. |
| V7 | `match.rules` entries are non-empty strings; a warning (not an error) is logged for names not seen in the loaded Falco rules list, if that list is provided via `KESTREL_KNOWN_RULES_FILE`. | Catches rule-name typos early without coupling startup to Falco. |
| V8 | Durations and sizes parse and stay within bounds. | |

### 4.1 Recommended action order

`label` → `isolate` → `collect_evidence` → `terminate` → `notify`

- `isolate` before `collect_evidence` shortens time to containment. Evidence collection reads the API and logs; isolation does not change either, except labels, and the original labels are preserved in the `kestrel.io/original-labels` annotation which `pod.json` captures.
- `notify` last so the summary includes every result.
- Only V4 is enforced. Other orders are allowed but logged as a warning.

This differs from the brief's example (`label, collect_evidence, isolate, terminate`). The trade-off is recorded in [ADR-0002](adr/0002-graduated-response-isolate-before-terminate.md).

### 4.2 Mandatory protected namespaces

`kube-system`, `falco`, `kestrel`, `monitoring` are compiled into the responder. The policy can add namespaces, never remove these.

### 4.3 Partial isolation

When `isolate` returns `partial` (another NetworkPolicy still allows traffic to the pod):

- `onPartial: continue` (default): carry on with the list. The partial result is audited and notified.
- `onPartial: terminate`: if `collect_evidence` is in the list and succeeds, `terminate` runs even if it was not listed. The audit record notes the escalation.

## 5. Reference policy for the six scenarios

Rule names below are the stable Falco rules named in the brief plus the Kestrel custom rule. **Priorities are deliberately not used as match criteria**; they must be read from the installed rules file before being written anywhere (see [attack-scenarios.md](attack-scenarios.md) section 2).

```yaml
apiVersion: kestrel.io/v1alpha1
kind: ResponsePolicy
defaults:
  dryRun: true
  dedupWindow: 60s
  protectedNamespaces: [kube-system, falco, kestrel, monitoring]
  rateLimit: { capacity: 10, refillPerMinute: 10 }
  isolate: { detach: true, onPartial: continue }
  evidence: { maxLogBytes: 5Mi, maxTotalBytes: 50Mi, timeout: 30s }

rules:
  # Scenario 1: could be a legitimate admin. Flag and tell a human.
  - name: shell-in-container
    match: { rules: ["Terminal shell in container"] }
    actions: [label, notify]

  # Scenario 2: credential access. Contain and keep evidence, do not kill.
  - name: sensitive-file-read
    match: { rules: ["Read sensitive file untrusted", "Search Private Keys or Passwords"] }
    actions: [label, isolate, collect_evidence, notify]

  # Scenario 3: interactive attacker access. Full response.
  - name: reverse-shell
    match:
      rules:
        - "Redirect STDOUT/STDIN to Network Connection in Container"
        - "Netcat Remote Code Execution in Container"
    actions: [label, isolate, collect_evidence, terminate, notify]

  # Scenario 4: container drift. Full response.
  - name: container-drift
    match: { rules: ["Drop and execute new binary in container"] }
    actions: [label, isolate, collect_evidence, terminate, notify]

  # Scenario 5: API recon with the service account token. Contain, keep evidence.
  - name: k8s-api-recon
    match: { rules: ["Contact K8S API Server From Container"] }
    actions: [label, isolate, collect_evidence, notify]

  # Scenario 6: resource hijacking. Cut egress and kill.
  - name: crypto-mining
    match: { rules: ["Kestrel Outbound Connection to Mining Pool Port"] }
    actions: [label, isolate, collect_evidence, terminate, notify]
```

Brief note on scenario 1: the brief lists the response as "notify + label". The order above is `label, notify` so the notification can confirm the label was applied.

## 6. Dry-run behavior

Effective dry-run for an incident is true if any of these is true: `KESTREL_FORCE_DRY_RUN`, `defaults.dryRun`, the matched rule's `dryRun`. In dry-run:

- Read calls (GET pod, list NetworkPolicies) still run, so the "would do" record is accurate.
- No `patch`, `create`, `delete` reaches the API server, no evidence is written, and Discord receives a message marked `DRY RUN`.
- The e2e suite proves this by comparing `resourceVersion` of every object in the target namespace before and after a dry-run incident (TC-SAF-03 in [testing-and-ci.md](testing-and-ci.md)).

## 7. Rollout procedure

1. Ship with `dryRun: true`.
2. Run all scenarios; review audit records and `KestrelDryRun` Events.
3. Flip a single rule to live by setting `defaults.dryRun: false` and `dryRun: true` on every other rule.
4. Repeat per rule until all are live.
