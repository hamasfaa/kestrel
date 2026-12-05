# Product Requirements: Kestrel

|              |                                                                    |
| ------------ | ------------------------------------------------------------------ |
| Version      | 0.1 (draft)                                                        |
| Date         | 2026-11-21                                                         |
| Owner        | Project owner (portfolio author)                                   |
| Source brief | [../prompt-kestrel-runtime-ir.md](../prompt-kestrel-runtime-ir.md) |

## 1. Problem

Falco tells a team that a container is doing something malicious. It does not stop the attacker. In many teams an analyst still reads the alert, finds the pod, and decides what to do, so an attacker can keep a shell open for hours, longer outside working hours. Naive automation (kill the pod on any alert) is not the answer either: it destroys the evidence an investigation needs and can take down a legitimate workload on a false positive.

## 2. Product statement

Kestrel is a Kubernetes runtime incident responder. It receives Falco alerts through Falcosidekick, decides on a response from a declarative policy, and executes that response through the Kubernetes API in a fixed order: preserve evidence before anything destructive, contain before terminating, and never touch namespaces it has been told to protect. Every action is audited, idempotent, measurable, and can run in dry-run mode.

## 3. Goals and non-goals

### Goals

| ID  | Goal                                                            | Measured by                                                                                                       |
| --- | --------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| G1  | Detect the six attack scenarios in real time from syscalls.     | Each scenario produces the expected Falco rule hit (see [attack-scenarios.md](attack-scenarios.md)).              |
| G2  | Respond automatically with a graduated, policy-driven response. | Each scenario produces the policy's action list with no human input.                                              |
| G3  | Preserve forensic evidence with a verifiable chain of custody.  | Evidence exists before `terminate`; `sha256sum -c` passes; manifest digest matches the audit record.              |
| G4  | Be safe by construction.                                        | Dry-run changes nothing; protected namespaces are never modified; dedup and rate limit hold under an event flood. |
| G5  | Measure response speed.                                         | p50/p95 of pipeline latency, time to containment and time to termination published in the README.                 |
| G6  | Be reproducible.                                                | A fresh lab host (WSL2 Ubuntu or an Ubuntu 24.04 VM, ADR-0007) reaches a working lab by following the README only.                                       |

### Non-goals

- Production, multi-node, or paid cloud environments.
- Attacking anything outside the lab cluster.
- A custom UI. Falcosidekick UI and Grafana cover visualization.
- Replacing Falco Talon. Talon is a comparison point in [ADR-0001](adr/0001-custom-responder-vs-falco-talon.md).

## 4. Personas

| Persona              | Need                                                                                                             | What Kestrel gives them                                                                     |
| -------------------- | ---------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| On-call SOC analyst  | Know what happened, that it is contained, and where the evidence is, without being the first responder at 3 a.m. | Discord summary with incident ID, actions taken and evidence digest; runbook for follow-up. |
| Platform engineer    | Automation that cannot take down the platform or a healthy workload.                                             | Protected namespaces, dry-run, dedup, rate limit, least-privilege RBAC.                     |
| Reviewer / recruiter | Understand in two minutes what was built and whether it works.                                                   | README with diagram, demo, MITRE table, measured MTTR.                                      |
| Adversary (lab only) | Gain and keep code execution in a container.                                                                     | The vulnerable app and attack scripts that model the kill chain.                            |

## 5. User stories

- **US-1** As an analyst, when an attacker opens a reverse shell, I want the pod isolated and then terminated automatically, so the attacker loses access before I am even paged.
- **US-2** As an analyst, I want a copy of the pod spec, logs, related events and the Falco event saved with hashes before the pod is deleted, so I can investigate and prove the evidence was not altered.
- **US-3** As an analyst, when an interactive shell appears that might be an admin, I want a notification and a flag on the pod, not an outage.
- **US-4** As a platform engineer, I want to run the responder in dry-run first and read "would do X" records, so I can tune the policy before it acts.
- **US-5** As a platform engineer, I want a guarantee that `kube-system`, `falco`, `kestrel` and `monitoring` are never touched, even if the policy is wrong.
- **US-6** As a platform engineer, I want a burst of alerts to produce a bounded number of actions, so a noisy rule cannot cause an action storm.
- **US-7** As an analyst, I want to release a pod from quarantine after a false positive with a documented procedure.
- **US-8** As a reviewer, I want one command per scenario and one for all scenarios, so I can watch the response myself.

## 6. Functional requirements

### 6.1 Event intake (FR-ING)

| ID        | Requirement                                                                                              | Acceptance criteria                                                                                                                                           |
| --------- | -------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| FR-ING-01 | Expose `POST /v1/events/falco` for Falcosidekick webhook payloads.                                       | A valid payload returns `202` with an incident ID within the request, before any Kubernetes call.                                                             |
| FR-ING-02 | Authenticate every webhook call with a shared secret sent in a custom header, compared in constant time. | Missing or wrong secret returns `401`; comparison uses `hmac.compare_digest`; secret never appears in logs.                                                   |
| FR-ING-03 | Limit request body size.                                                                                 | A body over the limit (default 64 KiB) returns `413` without being fully read into memory.                                                                    |
| FR-ING-04 | Validate the payload with a strict schema.                                                               | Malformed payload returns `422`; an event without `k8s.ns.name` or `k8s.pod.name` is accepted, ignored, counted and logged with reason `missing_pod_context`. |
| FR-ING-05 | Process events asynchronously through a bounded internal queue.                                          | Queue full returns `503` and increments a drop counter. No Kubernetes call runs on the event loop.                                                            |
| FR-ING-06 | Expose `/healthz`, `/readyz`, `/metrics`.                                                                | See [responder-design.md](responder-design.md) section 3.                                                                                                     |
| FR-ING-07 | Shut down gracefully.                                                                                    | On SIGTERM readiness fails first, in-flight incidents finish within the grace period, remaining queued incidents are logged as dropped.                       |

### 6.2 Policy (FR-POL)

| ID        | Requirement                                                              | Acceptance criteria                                                                                |
| --------- | ------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------- |
| FR-POL-01 | Load policy from a YAML file mounted from a ConfigMap.                   | Invalid policy fails startup with a clear error; readiness never goes green on a bad policy.       |
| FR-POL-02 | Match on rule name, tags and minimum priority to an ordered action list. | Matching semantics in [policy-reference.md](policy-reference.md) section 3, covered by unit tests. |
| FR-POL-03 | Provide defaults `dryRun`, `dedupWindow`, `protectedNamespaces`.         | The four mandatory protected namespaces are always protected even if omitted from the file.        |
| FR-POL-04 | Reject unsafe action orderings at load time.                             | A policy with `terminate` not preceded by `collect_evidence` fails validation.                     |

### 6.3 Response actions (FR-ACT)

| ID        | Requirement                                                                                                                                    | Acceptance criteria                                                                                                                                                                                                 |
| --------- | ---------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| FR-ACT-01 | `notify`: send a response summary to Discord, separate from the raw Falcosidekick alert.                                                       | Message contains incident ID, rule, priority, namespace/pod, each action with result, evidence digest, dry-run flag. Mentions are disabled.                                                                         |
| FR-ACT-02 | `label`: flag the pod with labels and annotations.                                                                                             | `kestrel.io/flagged=true` plus rule, incident ID and time annotations. Does not isolate on its own.                                                                                                                 |
| FR-ACT-03 | `isolate`: contain the pod's network traffic.                                                                                                  | Quarantine NetworkPolicy exists in the namespace, pod carries `kestrel.io/quarantine=true`, residual allow policies are detected and reported. See [ADR-0005](adr/0005-quarantine-under-additive-networkpolicy.md). |
| FR-ACT-04 | `collect_evidence`: write Falco event, pod spec/status, container logs (current and previous), related events and a SHA-256 manifest to a PVC. | Bounded by timeout and size; manifest verifies with `sha256sum -c`; digest of the manifest recorded in audit log, pod annotation and Discord.                                                                       |
| FR-ACT-05 | `terminate`: delete the pod after preceding actions finished.                                                                                  | Delete uses a UID precondition; skipped if evidence collection failed; behavior for Deployment-owned pods documented.                                                                                               |
| FR-ACT-06 | All actions are idempotent.                                                                                                                    | Running the same incident twice produces no extra objects and no errors.                                                                                                                                            |
| FR-ACT-07 | All actions honor dry-run.                                                                                                                     | In dry-run, zero write calls reach the API server; audit records say `dry_run` with the intended change.                                                                                                            |
| FR-ACT-08 | Test and document whether established connections survive isolation on k3s/kube-router.                                                        | Result recorded in [attack-scenarios.md](attack-scenarios.md) test TC-ISO-02 and in the README limitations.                                                                                                         |

### 6.4 Safeguards (FR-SAF)

| ID        | Requirement                                                              | Acceptance criteria                                                                                                                        |
| --------- | ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------ |
| FR-SAF-01 | Deduplicate on (rule, namespace, pod) within `dedupWindow`, thread-safe. | Concurrent identical events within the window yield one incident; the rest are counted as deduplicated.                                    |
| FR-SAF-02 | Global rate limit on incidents that reach action execution.              | A flood beyond the bucket results in audit-only records with result `rate_limited`.                                                        |
| FR-SAF-03 | Never act in a protected namespace.                                      | Enforced in code before policy evaluation and again by RBAC (no RoleBinding exists there).                                                 |
| FR-SAF-04 | Act only in configured target namespaces.                                | Events from any other namespace are ignored with reason `namespace_not_targeted`.                                                          |
| FR-SAF-05 | Serialize actions per pod.                                               | Two incidents for the same pod never run actions concurrently.                                                                             |
| FR-SAF-06 | Confirm the event refers to the pod that currently exists.               | The event's `container.id` must match a container in the pod's status; otherwise the incident is ignored with reason `container_mismatch`. |

### 6.5 Audit (FR-AUD)

| ID        | Requirement                                             | Acceptance criteria                                                                                        |
| --------- | ------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| FR-AUD-01 | Emit a structured JSON audit record per action.         | Schema in [responder-design.md](responder-design.md) section 8.                                            |
| FR-AUD-02 | Emit a Kubernetes Event on the affected pod per action. | Reasons such as `KestrelIsolated`, `KestrelEvidenceCollected`, `KestrelTerminated`, `KestrelActionFailed`. |

### 6.6 Lab and scenarios (FR-LAB)

| ID        | Requirement                                                                              | Acceptance criteria                                                                        |
| --------- | ---------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| FR-LAB-01 | Provide an intentionally vulnerable Python web app with a command injection entry point. | Banner "INTENTIONALLY VULNERABLE, LAB ONLY"; ClusterIP only; deliberate weaknesses listed. |
| FR-LAB-02 | Provide one command per scenario and one for all.                                        | `make attack-<n>` and `make attack-all` (or equivalent script).                            |
| FR-LAB-03 | Provide a custom Falco rule for the mining scenario.                                     | Rule loads without errors and fires on scenario 6.                                         |
| FR-LAB-04 | All attack traffic stays inside the cluster.                                             | Listeners and payload servers run in namespace `attacker`; no public IPs in any script.    |

## 7. Non-functional requirements

| ID         | Area            | Requirement                                                                                                                                            |
| ---------- | --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| NFR-SEC-01 | RBAC            | Namespaced Role per target namespace only. No ClusterRole bindings for action verbs. Exact verbs in [architecture.md](architecture.md) section 6.      |
| NFR-SEC-02 | Image           | Multi-stage build, minimal base, non-root, no build tools in final image, `readOnlyRootFilesystem`, all capabilities dropped, resource limits, probes. |
| NFR-SEC-03 | Network         | Responder NetworkPolicy: ingress from Falcosidekick (and Prometheus on the metrics port), egress only to DNS, API server and Discord.                  |
| NFR-SEC-04 | Threat model    | STRIDE model maintained in [threat-model.md](threat-model.md).                                                                                         |
| NFR-SEC-05 | Output safety   | Attacker-controlled strings (command lines, file names) are escaped in Discord, logs and evidence paths.                                               |
| NFR-QUA-01 | Code quality    | Full type hints; `ruff check`, `ruff format --check`, `mypy --strict` pass.                                                                            |
| NFR-QUA-02 | Design for test | Actions behind a Protocol; Kubernetes client injected, never global.                                                                                   |
| NFR-QUA-03 | Tests           | `pytest` unit tests with mocked Kubernetes API, coverage reported; e2e on kind with synthetic Falco payloads.                                          |
| NFR-SUP-01 | Supply chain    | `bandit`, `pip-audit`, Trivy (fail on CRITICAL), SBOM, image in GHCR signed with Cosign keyless.                                                       |
| NFR-SUP-02 | CI hygiene      | All GitHub Actions pinned to commit SHA; minimal `permissions` per job.                                                                                |
| NFR-SUP-03 | Pinning         | Helm charts, image tags and Python dependencies pinned (lockfile via `uv`).                                                                            |
| NFR-OBS-01 | Metrics         | Events received, deduplicated, ignored, actions by type and result, detection-to-response and pipeline latency histograms.                             |
| NFR-OBS-02 | Dashboards      | Grafana dashboards stored as JSON in the repo and provisioned automatically.                                                                           |
| NFR-RES-01 | Footprint       | Whole lab fits in 4 vCPU / 8 GB (WSL2 limit or VM, ADR-0007). Budget in [architecture.md](architecture.md) section 7.                                                          |
| NFR-DOC-01 | Docs            | English for code, comments, commits, README and docs. ADRs for significant decisions.                                                                  |

## 8. Success criteria (release gate for v1.0)

1. All six scenarios are detected and each gets its policy response with no human input.
2. Evidence is written before any destructive action, with hashes that verify.
3. No action touches a protected namespace. Dry-run mode changes nothing (verified by e2e test).
4. MTTR is measured and published in the README.
5. CI is green, e2e passes, the image is signed.
6. The lab rebuilds from scratch on a new lab host (WSL2 distro or VM) following the README.

## 9. Key metrics definitions

| Metric                         | Definition                                                               | Source                                                      |
| ------------------------------ | ------------------------------------------------------------------------ | ----------------------------------------------------------- |
| Detection latency (MTTD proxy) | `event.time` minus attack start timestamp recorded by the attack script. | Attack script log + audit log                               |
| Pipeline latency               | Time the responder received the event minus `event.time`.                | `kestrel_pipeline_latency_seconds`                          |
| Time to containment            | `isolate` completion minus `event.time`.                                 | `kestrel_detection_to_response_seconds{action="isolate"}`   |
| Time to termination            | `terminate` completion minus `event.time`.                               | `kestrel_detection_to_response_seconds{action="terminate"}` |
| MTTR (reported)                | p50 and p95 of time to containment and time to termination per scenario. | Benchmark notebook                                          |

**Targets** (set as proposals, confirmed by the S5-05 baseline): p95 time to containment under 5 s, p95 pipeline latency under 1 s, on the lab host with dry-run off. **[REAL DATA] 2026-12-05** (120 incidents, 20/scenario, `dryRun: false`, WSL2 lab — see testing-and-ci.md section 4): p95 time to containment ≤ 0.135 s and p95 pipeline latency ≤ 0.008 s across all scenarios, both well inside target. Time to termination p95 ≤ 0.19 s. The full-response tail (p95 up to 2.77 s) is dominated by the `notify` Discord round-trip, which is why containment/termination are reported separately.

## 10. Deliverables

- Repository: infra (k3s, Falco values, custom rules, observability), vulnerable app, responder, attack scripts, tests, CI workflows.
- README: problem, Mermaid architecture, demo GIF/video, quick start in five commands or fewer, MITRE table, MTTR table (p50/p95), responder security design, limitations, roadmap.
- Docs: `architecture.md`, `threat-model.md`, `runbook.md`, ADRs (custom responder vs Talon, isolate vs terminate, k3s vs kind at minimum).
- Career material: 3-minute demo script, three CV bullets with measured numbers, likely interview questions.

## 11. Stretch goals (after v1.0)

- Packet capture with `tcpdump` in an ephemeral container.
- Human-in-the-loop approval for destructive actions from Discord.
- Kubernetes audit log detection via the `k8saudit` plugin.
- Explicit deny with Cilium or AdminNetworkPolicy.
- Incident export to Wazuh.
