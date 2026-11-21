# Threat Model: Kestrel Responder

Version 0.1 (draft). Method: STRIDE per element of the data flow. Scope is the responder and the paths that reach it. Falco's own security is out of scope except where it feeds the responder.

## 1. Why the responder needs its own threat model

The responder holds credentials that can delete pods and change network policy. A compromised or misconfigured responder is a more dangerous tool than most of what it defends against. Every capability it has must be justified, bounded and observable.

## 2. Assets

| ID | Asset | Why it matters |
|---|---|---|
| A1 | Responder ServiceAccount token | Can patch and delete pods, create NetworkPolicies in target namespaces. |
| A2 | Webhook shared secret | Whoever holds it can submit events that trigger actions. |
| A3 | Discord webhook URL | Can post to the SOC channel; spoofed messages mislead analysts. |
| A4 | Evidence on the PVC | Forensic value depends on integrity; contents may include sensitive data. |
| A5 | Policy ConfigMap | Decides what gets killed. |
| A6 | Availability of target workloads | Wrong actions cause outages. |
| A7 | Audit trail (logs, Events) | Needed to reconstruct what the responder did. |

## 3. Trust boundaries

```mermaid
flowchart LR
    subgraph TB1["TB1: workload namespaces (untrusted)"]
        W[vulnerable-app / attacker]
    end
    subgraph TB2["TB2: falco namespace"]
        F[Falco] --> S[Falcosidekick]
    end
    subgraph TB3["TB3: kestrel namespace"]
        R[Responder] --> E[(Evidence PVC)]
        C[(Policy ConfigMap)] --> R
        X[(Secrets)] --> R
    end
    K[API server]
    D[Discord, internet]

    W -. syscalls observed .-> F
    S -- "webhook (crosses TB2 to TB3)" --> R
    R -- "SA token (crosses TB3 to control plane)" --> K
    R -- "HTTPS (crosses to internet)" --> D
    W -. "attacker-controlled strings inside alerts" .-> R
```

Important: event **content** originates in TB1. Command lines, file names and process names in `output` and `output_fields` are attacker-controlled even though the event arrives from Falcosidekick.

## 4. STRIDE analysis

### 4.1 Webhook endpoint

| STRIDE | Threat | Mitigation | Residual risk |
|---|---|---|---|
| S | Attacker in a workload pod sends a forged Falco event to make the responder isolate or kill a victim pod. | Shared secret header, constant-time compare (FR-ING-02); responder NetworkPolicy allows ingress only from Falcosidekick pods (NFR-SEC-03); `container.id` must match the target pod (FR-SAF-06). | An attacker who compromises Falcosidekick or reads the secret can forge events. Bounded by target allowlist, protected namespaces and rate limit. |
| T | Payload modified in transit. | Traffic stays on the pod network of a single node. | No TLS between Falcosidekick and responder in v1. Documented limitation; mTLS is a roadmap item (Falcosidekick supports mutual TLS for webhooks, `VERIFY`). |
| R | Responder denies receiving an event that it acted on, or vice versa. | Incident ID returned in the `202`; audit record per incident and per action. | Logs live on the node; a node compromise can erase them. |
| I | Error responses leak internals (stack traces, secret). | Generic error bodies; secret never logged; FastAPI debug off. | |
| D | Event flood exhausts memory or triggers an action storm. | Body size limit, bounded queue (`503` when full), dedup in handler, global rate limit before actions. | Flood still drops legitimate events while the queue is full. Visible through `kestrel_events_dropped_total`. |
| E | Payload parsing bug leads to code execution. | Pydantic validation, no `eval`, no YAML parsing of input, no shell calls anywhere in the responder; `bandit` in CI. | |

### 4.2 Policy and configuration

| STRIDE | Threat | Mitigation | Residual risk |
|---|---|---|---|
| T | Policy edited to terminate on a broad match (for example `minPriority: Notice` with `terminate`). | ConfigMap in protected namespace `kestrel`; strict schema; V4 ordering rule; dry-run default; rollout procedure per rule. | Anyone with edit rights on `kestrel` can still write a harmful but valid policy. RBAC on that namespace is the control. |
| T | Typo silently disables a protection (`protectedNamespace:`). | `extra="forbid"`; mandatory protected floor compiled in. | |
| D | Bad policy stops the responder. | Readiness fails, old ReplicaSet keeps serving during rollout. | |
| E | Policy targets a namespace the operator did not intend. | Target allowlist in env must match RoleBindings; without RBAC the API returns `403`. | |

### 4.3 Responder to Kubernetes API

| STRIDE | Threat | Mitigation | Residual risk |
|---|---|---|---|
| S | Responder acts on a different pod with the same name (StatefulSet recreation, name reuse). | UID recorded after lookup; JSON patch `test` on UID; delete with UID precondition. | |
| T | Responder's token stolen and used to delete pods across the cluster. | Namespaced Roles in target namespaces only; no cluster-scoped grants; no `secrets`, `exec`, `watch`; token is a projected, time-bound token (Kubernetes default for mounted SA tokens). | Within target namespaces, a stolen token can delete any pod. Accepted: that is the responder's job. |
| E | Responder pod compromised (dependency CVE). | Distroless/slim non-root image, read-only root FS, no capabilities, seccomp RuntimeDefault, `pip-audit`, Trivy, signed image, egress NetworkPolicy. | Zero-days in dependencies. |
| D | Responder overloads the API server. | Rate limit on incidents, per-action timeouts, no watch loops. | |

### 4.4 Evidence store

| STRIDE | Threat | Mitigation | Residual risk |
|---|---|---|---|
| T | Evidence altered after collection. | `MANIFEST.sha256`, manifest digest copied to audit log, pod annotation, Kubernetes Event and Discord. Files `0440`, written atomically. | Root on the node can rewrite PVC files and the manifest, but not the Discord copy of the digest. |
| I | Evidence contains secrets (env values, tokens in logs) and is read by the wrong person. | PVC only mounted by responder and the runbook's read-only reader pod; namespace `kestrel` RBAC restricted. | local-path volumes are plain directories on the node. |
| D | Disk fills up. | Per-log and per-incident size caps; readiness checks free space; `terminate` blocked if evidence fails. | Many incidents over time still fill the volume. Retention is a manual runbook step in v1. |

### 4.5 Outbound notifications

| STRIDE | Threat | Mitigation | Residual risk |
|---|---|---|---|
| S | Attacker crafts a command line containing `@everyone`, fake links or markdown that makes the summary lie. | `allowed_mentions.parse = []`; attacker strings in code blocks with backticks escaped; length capped. | |
| I | Discord URL leaks through logs. | Read from file, never logged, redacted in error messages. | |
| D | Discord rate limits notifications. | One retry under 5 s, then audit failure; aggregated message for rate-limited incidents. | |

### 4.6 Misconfiguration that harms legitimate workloads

| Threat | Mitigation |
|---|---|
| Admin `kubectl exec` triggers termination. | Scenario 1 policy is label + notify only. |
| False positive isolates a healthy replica. | `isolate` detaches the pod, so the ReplicaSet restores capacity. Runbook has a release procedure. |
| A noisy rule kills many pods. | Rate limit; dedup; rollout procedure per rule in dry-run. |
| Responder acts in platform namespaces. | Two layers: code check and absence of RBAC. |

## 5. Abuse cases tested

| Abuse case | Test |
|---|---|
| Forged event without secret | TC-SAF-05 |
| Forged event with valid secret but wrong container | TC-SAF-06 |
| Event for protected namespace | TC-SAF-01 |
| Flood | TC-SAF-02 |
| Dry-run is truly inert | TC-SAF-03 |
| Mention injection in Discord | unit test on notify formatter |
| Path traversal through pod name | unit test on name validation and evidence paths |

## 6. Accepted risks (v1)

1. No TLS on the Falcosidekick to responder hop.
2. Single replica, in-memory state.
3. Discord egress cannot be restricted by FQDN with standard NetworkPolicy.
4. Established connections may survive isolation (pending TC-ISO-02).
5. Evidence integrity relies on copies of the manifest digest outside the node, not on signing. Signing the manifest (for example with a key held outside the cluster) is a roadmap item.
