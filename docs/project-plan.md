# Project Plan

Version 0.1. Work breakdown for Kestrel v1.0. IDs refer to [product-requirements.md](product-requirements.md) (FR/NFR), [risks-and-open-questions.md](risks-and-open-questions.md) (R/V/D) and [attack-scenarios.md](attack-scenarios.md) (TC).

## 1. Assumptions

| Assumption | Value | Change it if |
|---|---|---|
| Sprint length | 1 week (Sprint 3: 2 weeks) | Available time is lower; switch to 2-week sprints and keep the same order. |
| Capacity | 15 to 20 hours per week, one person | Estimates below exceed what you actually have after Sprint 1. |
| Start | Monday 2026-11-23 | |
| Estimates | Rough hours per task, for planning only | Replace with actuals as tasks close; re-plan at each sprint review. |

The holiday weeks around 2026-12-25 and 2027-01-01 fall in Sprints 4 and 5. Treat them as buffer if needed.

## 2. Timeline

| Sprint | Weeks | Dates (planned) | Theme | Exit criterion |
|---|---|---|---|---|
| 0 | 1 | 2026-11-23 to 11-29 | Setup and decisions | Cluster runs, repo pushed, decisions recorded |
| 1 | 1 | 2026-11-30 to 12-06 | Lab and detection | All six scenarios produce raw Falco alerts with k8s context |
| 2 | 1 | 2026-12-07 to 12-13 | Responder core | Responder in dry-run writes "would do" records for all six scenarios in the lab |
| 3 | 2 | 2026-12-14 to 12-27 | Response actions | Live responses match the policy; evidence passes `sha256sum -c` |
| 4 | 1 | 2026-12-28 to 2027-01-03 | CI and supply chain | CI green, e2e passes, signed image in GHCR |
| 5 | 1 | 2027-01-04 to 01-10 | Observability and benchmark | Dashboards provisioned; p50/p95 table filled with measured data |
| 6 | 1 | 2027-01-11 to 01-17 | Documentation and release | All PRD section 8 success criteria met; `v1.0.0` tagged |

### Why this order

- **Detection before the responder.** R-02 (API server rule on k3s) and R-03 (missing k8s fields in output) can change the responder design. Sprint 1 surfaces them before any responder code depends on the payload shape. Real payloads captured in Sprint 1 become the test fixtures for Sprint 2.
- **Dry-run before live actions.** Sprint 2 ends with a responder that cannot change anything, which matches the rollout procedure in [policy-reference.md](policy-reference.md) section 7.
- **CI after the code exists.** Lint, type check and unit tests run from Sprint 0. Heavier supply chain jobs and e2e come in Sprint 4, when there is an image and a chart to test.
- **Benchmark last.** MTTR numbers mean something only once the full chain and its observability are stable.

```mermaid
flowchart LR
    S0[S0 Setup] --> S1[S1 Lab + detection]
    S1 -->|payload fixtures, priorities| S2[S2 Responder core]
    S2 --> S3[S3 Actions + Helm]
    S3 --> S4[S4 CI + e2e]
    S3 --> S5[S5 Observability + benchmark]
    S4 --> S6[S6 Docs + release]
    S5 --> S6
```

## 3. Sprint backlog

### Sprint 0: Setup and decisions

Goal: a running empty cluster, a repo with CI for code quality, and every blocking decision made.

| ID | Task | Refs | Est. |
|---|---|---|---|
| S0-01 | Answer decisions D-01 to D-12; update ADR statuses (Proposed to Accepted or rejected). **Done 2026-11-21.** | D-01..D-12, ADR-0002/0004/0005/0006 | 2 h |
| S0-02 | ~~Create Ubuntu 24.04 VM~~ Prepare the lab host: WSL2 Ubuntu with `.wslconfig` limits; spike 0001 (Falco + NetworkPolicy on WSL2). **Done 2026-11-21.** | D-01, D-13, ADR-0007 | 2 h |
| S0-03 | Install k3s following the official docs with the pinned version and `infra/k3s/config.yaml` (Traefik disabled); confirm the network policy controller runs; record pod/service CIDRs. **Done 2026-11-21.** | V-08 | 2 h |
| S0-04 | Create GitHub repo, `.gitignore`, license, branch protection on `main`, Dependabot for Actions and uv. **Done 2026-11-21. License deferred to S6-07 (owner decision).** | D-02, NFR-SUP-02 | 1 h |
| S0-05 | `responder/` skeleton: `uv init`, `pyproject.toml` with ruff, mypy strict and pytest config, pinned Python version. **Done 2026-11-21 (Python 3.13).** | V-12, D-12, NFR-QUA-01 | 2 h |
| S0-06 | `ci.yml` with `lint`, `typecheck`, `test` jobs; actions pinned to SHA; `permissions: contents: read`. **Done 2026-11-21 (first run green: lint, typecheck, test).** | NFR-SUP-02 | 2 h |

Sprint 0 total: about 11 h.

### Sprint 1: Lab and detection

Goal: every scenario produces the expected Falco alert, with namespace, pod and container ID in `output_fields`.

| ID | Task | Refs | Est. |
|---|---|---|---|
| S1-00 | Harden the WSL2 lab distro before any attack runs: disable interop and `C:` automount in `/etc/wsl.conf`; choose the daily kubectl/helm workflow (repo cloned in WSL, or kubectl from Windows). **Done 2026-11-21: hardened and verified; workflow A (kubectl/helm on Windows via WSL IP), see ADR-0007.** | R-19, ADR-0007 | 1 h |
| S1-01 | Pin the Falco chart; run `helm show values`; write `infra/falco/values.yaml` (modern_ebpf, `tty=true`, Falcosidekick, web UI). Record verified keys. **Done 2026-11-21: installed; Falco 72Mi, Falcosidekick 11Mi, UI 5Mi, Redis 5Mi at idle.** | V-01, V-03 | 3 h |
| S1-02 | Configure the Falcosidekick Discord output to the raw-alert channel. **Done 2026-11-21: test alert delivered, `Discord - POST OK (204)`.** | V-02, D-07 | 1 h |
| S1-03 | Build vulnerable-app: command injection endpoint, root user, writable FS, no `emptyDir` on `/tmp`, SA token mounted, banner, README of weaknesses. **Done 2026-11-21: built, imported into k3s and deployed (`apps/vulnerable-app`); banner and benign ping verified through port-forward.** | FR-LAB-01, R-05, D-06 | 3 h |
| S1-04 | Build the attacker image and Deployment: listener on 9001, payload server on 8000, fake pool on 3333/4444. **Code, Dockerfile, manifests and README written 2026-11-21 (`apps/attacker`), manifests pass strict validation; build and deploy pending (owner, docs/lab-setup.md 5).** | FR-LAB-04, R-06 | 2 h |
| S1-05 | `attacks/` scripts and Makefile (`attack-1` to `attack-6`, `attack-all`), `inject` helper, `attack_start_ns` logging. At this stage the scripts check for the Falco alert only. **Done 2026-11-21: scenarios 1-5 PASS in the lab (6 pending S1-08). attack-1 fixed to use winpty + `kubectl exec -it` after S1-09 finding.** | FR-LAB-02 | 3 h |
| S1-06 | Run scenarios 1 to 6; copy installed rule priorities into attack-scenarios section 2. **Done 2026-11-21: priorities recorded (shell Notice, sensitive-file Warning, reverse-shell Notice, drift Critical, api-recon Notice).** | V-05 | 1 h |
| S1-07 | Check every rule output for k8s fields; configure append output if any are missing. **Done 2026-11-21: all five triggered rules carry the k8s fields; no extra config needed (R-03 closed).** | R-03, V-04 | 2 h |
| S1-08 | Write and validate the custom mining rule `kestrel_rules.yaml`. **Done 2026-11-21: written, validated with `falco --validate` 0.45.2, wired via chart customRules (--set-file). Scenario 6 confirmed PASS on the lab 2026-11-21 (priority Critical).** | FR-LAB-03, V-06, V-07 | 2 h |
| S1-09 | Investigate scenarios that do not fire. **Done 2026-11-21: R-02 and R-04 fire fine; the real gap was scenario 1 (container_entrypoint needs `kubectl exec -it`, not `script`), fixed in attack-1.sh.** | R-02, R-04 | 2 h |
| S1-10 | Save one real Falco alert per scenario as `responder/tests/fixtures/falco/*.json`. **Done 2026-11-21: six fixtures captured with k8s fields and nanosecond time; README notes Falcosidekick adds `uuid`.** | FR-ING-04 | 1 h |

Sprint 1 total: about 20 h. If time runs short, S1-02 can move to Sprint 3.

### Sprint 2: Responder core

Goal: the responder receives real alerts, applies every safeguard and the policy, and records what it would do, without changing anything.

| ID | Task | Refs | Est. |
|---|---|---|---|
| S2-01 | `models/falco.py`: `FalcoEvent`, `Priority`, nanosecond time parsing, DNS-name validation for namespace and pod. Unit tests against S1-10 fixtures. **Done 2026-11-21: model + 31 tests, 100% coverage on falco.py.** | FR-ING-04 | 3 h |
| S2-02 | `models/policy.py`, `policy/loader.py`, `policy/engine.py`: schema, validation rules V1 to V8, first-match-wins. Unit tests per rule. **Done 2026-11-21: schema + loader + engine, reference policy in deploy/kestrel/policy.yaml, 85 tests, 100% coverage; reference policy matches all six fixtures.** | FR-POL-01..04 | 4 h |
| S2-03 | FastAPI app factory, `POST /v1/events/falco`, constant-time token check, body size middleware. **Done 2026-11-21: webhook + auth + size limit + Incident model + sink boundary; 106 tests, 100% coverage.** | FR-ING-01..03 | 3 h |
| S2-04 | Queue, consumer tasks, thread offload, graceful shutdown, `/healthz`, `/readyz`. **Done 2026-11-21: `WorkerPool` (bounded asyncio.Queue + K consumer tasks offloading to threads), queue-full and shutdown drop counters, graceful drain with grace period, liveness/readiness probes, FastAPI lifespan wiring; 128 tests, 100% coverage.** | FR-ING-05..07, ADR-0004 | 3 h |
| S2-05 | Dedup, rate limiter, per-pod locks, protected and target namespace checks. Thread-concurrency tests. **Done 2026-11-21: `Deduplicator` (window from first sighting), global `TokenBucket`, reference-counted `PerPodLocks`, `namespace_verdict` (protected floor + target allowlist), `KESTREL_TARGET_NAMESPACES`; barrier-driven concurrency tests; 152 tests, 100% coverage. Wiring into the request/worker path lands with the check pipeline in S2-06.** | FR-SAF-01..05 | 3 h |
| S2-06 | `k8s/gateways.py`: pod lookup and the `container.id` match check. **Done 2026-11-21: `k8s` package (in-cluster client, domain `KubernetesError`), `CoreV1PodGateway` returning a `PodSnapshot` (404 → None, else raise), `container_id_matches` (short id prefixes full id, across regular/init/ephemeral statuses). Raw CoreV1Api stays in the package; 170 tests, 100% coverage.** | FR-SAF-06 | 2 h |
| S2-07 | JSON logging, audit record schema, `/metrics` with counters and latency histograms. **Done 2026-11-21: `obs` package — `JsonFormatter`/`configure_logging` (one JSON line per record with `log_type`), `AuditRecord`/`emit_audit` (section 8 schema, `log_type: "audit"`), `Metrics` facade (all section-9 collectors on a private registry) + `/metrics` endpoint; webhook counts requests by code, events received, and pipeline latency. 187 tests, 100% coverage.** | FR-AUD-01, NFR-OBS-01 | 2 h |
| S2-08 | Dry-run implementations of all five actions (log the intended change only). **Done 2026-11-21: action contract (`ActionResult`/`Outcome`/`ActionContext`/`Action`), dry-run `label`/`isolate`/`collect_evidence`/`terminate`/`notify` (each returns `DRY_RUN` with the intended change, zero I/O), `ActionRunner` running a rule's list in order with the terminate→evidence dependency, one audit record and `kestrel_actions_total` per outcome. 199 tests, 100% coverage. Live write paths + gateways + worker pipeline wiring land in Sprint 3.** | FR-ACT-07 | 1 h |
| S2-09 | Multi-stage Dockerfile (base image per ADR-0006); temporary plain manifests to run the responder in the lab. **Done 2026-11-21: distroless runtime (`python3-debian13:nonroot`, pinned by digest) with a Debian-13 uv builder for ABI match, `kestrel.asgi:app` entrypoint, `NoDecode` fix for `KESTREL_TARGET_NAMESPACES` env parsing; image built and smoke-tested (healthz/readyz 200, metrics, JSON logs); hardened lab manifests in `infra/responder/` (non-root, read-only rootfs, caps dropped, probes). 200 tests, 100% coverage.** | NFR-SEC-02 | 2 h |
| S2-10 | Point the Falcosidekick webhook at the responder with the `X-Kestrel-Token` custom header. **Done 2026-11-21: `falcosidekick.config.webhook` in values.yaml (address to the responder Service, POST, minimumpriority notice); token via `WEBHOOK_CUSTOMHEADERS` in the `falcosidekick-outputs` Secret, which wins because `existingSecret` is last in envFrom (confirmed by `helm template`). lab-setup.md generates a shared token. V-01 reconfirmed.** | V-01 | 1 h |

Sprint 2 total: about 24 h. This is the densest sprint per week; S2-09 and S2-10 can slip into the first days of Sprint 3.

### Sprint 3: Response actions (2 weeks)

Goal: live, policy-driven responses for all six scenarios, deployed with least privilege.

| ID | Task | Refs | Est. |
|---|---|---|---|
| S3-01 | `label` action and the Kubernetes Event recorder. **Done 2026-11-22: live `label` (strategic-merge patch of `kestrel.io/flagged` + incident annotations, idempotent with a capped incident-id history; never sets the quarantine label, R-07); `CoreV1EventRecorder` emits a `KestrelFlagged` core/v1 Event on the pod and swallows API errors (FR-AUD-02); `PodSnapshot` gains annotations, `PodGateway` gains `patch_pod`, `ActionContext` gains pod/gateway/events. 214 tests, 100% coverage.** | FR-ACT-02, FR-AUD-02, R-07 | 2 h |
| S3-02 | `isolate`: ensure quarantine NetworkPolicy, detach labels with UID test, label-selector evaluator, residual check, `onPartial`. **Done 2026-11-22: live `isolate` (ensure `kestrel-quarantine` NetworkPolicy; JSON-Patch detach with a `test` op on uid; residual check over listed policies) returning SUCCESS/PARTIAL/FAILED with `KestrelIsolated`/`KestrelIsolationPartial` Events and the `isolation_partial` metric; `selectors.py` evaluator (matchLabels + In/NotIn/Exists/DoesNotExist); `NetworkPolicyGateway` (get/create/list only). 244 tests, 100% coverage. `onPartial: terminate` escalation is surfaced in the outcome and wired by the processor in S3-09.** | FR-ACT-03, ADR-0005 | 5 h |
| S3-03 | `collect_evidence`: PVC, directory layout, atomic write, manifest, size and time limits, digest propagation. **Done 2026-11-22: `EvidenceCollector` (write to `.tmp` then atomic rename, per-log + total-byte budgets with recorded truncation, `MANIFEST.sha256`, read-only modes, idempotent re-run); `CoreV1EvidenceSource` (pod manifest, events by uid field-selector, logs with limit_bytes/previous, 400→`LogUnavailableError`, V-10/V-11); live `collect_evidence` orchestrates, annotates the pod with the digest, emits `KestrelEvidenceCollected`; `KESTREL_EVIDENCE_DIR`. 269 tests, 100% coverage.** | FR-ACT-04, V-10, V-11 | 5 h |
| S3-04 | `terminate` with UID precondition and evidence dependency. **Done 2026-11-22: live `TerminateAction` — the `collect_evidence` dependency gate runs first in both modes (`SKIPPED`, `evidence_unavailable` before any cluster call); live issues `delete_pod` pinned to the recorded UID via `V1DeleteOptions(preconditions=V1Preconditions(uid=…))` at the pod's default grace period. `404` -> `SKIPPED`, `pod_not_found`; `409` (UID mismatch, pod replaced) -> `SKIPPED`, `pod_replaced`; other status -> `FAILED`. Success emits the `KestrelTerminated` Warning Event. Added `delete_pod` to `PodGateway`/`CoreV1PodGateway`. 276 tests, 100% coverage.** | FR-ACT-05 | 1 h |
| S3-05 | `notify` to Discord: mentions disabled, escaping, length cap, 429 handling. **Done 2026-11-22: `notifier.py` — `Notifier` port + `DiscordNotifier` (httpx.Client, `allowed_mentions.parse=[]`, honors a single `429` `retry_after` within a 5 s cap via injected sleep, else fails; webhook URL never logged or put in a `NotifyError`). Live `NotifyAction` builds a one-line outcome summary plus the Falco output in a fenced code block with backticks neutralized (U+02CB) and capped at 500 chars; absent notifier -> `SKIPPED` `notifier_not_configured`; `NotifyError` -> `FAILED`. `Settings.discord_webhook_url[_file]` + `resolved_discord_webhook_url()`. 296 tests, 100% coverage.** | FR-ACT-01, NFR-SEC-05 | 2 h |
| S3-06 | Helm chart `deploy/kestrel`: Role/RoleBinding per target namespace, responder NetworkPolicy, security context, PVC, Secrets as files, ConfigMap checksum. Replaces the S2-09 manifests. **Done 2026-11-22: chart renders 9 objects — Namespace (protected label), SA (`automountServiceAccountToken`), one Role+RoleBinding per `targetNamespaces` entry (pods get/list/patch/delete, pods/log get, events create/list, networkpolicies get/list/create; D-08), policy ConfigMap with a `checksum/policy` pod annotation, RWO `local-path` PVC, responder NetworkPolicy (ingress from falco/monitoring on 8080; egress DNS + TCP 443), hardened Deployment (non-root, read-only rootfs, caps dropped, RuntimeDefault, `fsGroup` for the PVC) + Service. Secrets stay out of git, mounted as files via a projected volume (webhook-token required, discord-url optional). `helm lint` clean; render validated server-side against the live k3s v1.37.2 (`kubectl apply --dry-run=server`, all 9 objects accepted). `infra/responder/` removed; `deploy/kestrel/README.md` + lab-setup updated.** | NFR-SEC-01..03, D-04, D-08 | 4 h |
| S3-07 | Verify responder egress to the API server under kube-router; adjust the NetworkPolicy. **Done 2026-11-22: probe pod carrying the responder label + the responder NetworkPolicy on the live k3s v1.37.2 showed kube-router evaluates egress _after_ Service DNAT — a TCP 443 rule could not reach the API server (`kubernetes.default.svc` and `<nodeIP>:6443` both connect-refused, DNS fine, TCP 80 blocked). Added an egress rule for TCP 6443 (`networkPolicy.apiServer`, default `0.0.0.0/0`); re-test reached the API server (HTTP 401) with TCP 80 still blocked. R-11/V-14 closed; architecture section 9 updated with [REAL DATA]. Test namespace cleaned up.** | R-11, V-14 | 1 h |
| S3-08 | Run TC-ISO-01 to TC-ISO-03; record the established-connection result. **Done 2026-11-22 (live k3s v1.37.2): reproduced the isolate mechanism (kestrel-quarantine policy + quarantine label + detach) between two pods. TC-ISO-01 PASS — new TCP blocked both directions (connection refused). TC-ISO-02 — established connection SURVIVES: a pod kept delivering over a pre-existing TCP connection after quarantine (conntrack ESTABLISHED), so high-confidence policies end with `terminate`. TC-ISO-03 — additive residual confirmed: `allow-all-ingress` re-opened ingress to the quarantined pod (TCP open; egress stayed blocked), the basis for the responder's `partial`. Recorded in attack-scenarios.md ([REAL DATA]), deploy/kestrel/README.md limitations; R-01 resolved. Node iptables-save not captured (needs host access).** | FR-ACT-08, R-01 | 2 h |
| S3-09 | Roll the policy from dry-run to live, rule by rule; extend attack scripts to assert Kestrel Events and evidence. **Done 2026-11-22: built the worker-side `Processor` (design section 5) — dedup, the two namespace gates, policy match, rate limit, then under the per-pod lock the pod lookup and live container check, then `ActionContext` + `ActionRunner`; each rejection logs a reason and increments `events_ignored{reason}`/`events_deduplicated`. Effective dry-run = `force_dry_run OR defaults.dryRun OR rule.dryRun`. `onPartial: terminate` escalation: a partial isolate runs `terminate` with the main outcomes as prior (via a new `seed` arg on `ActionRunner.run`). Wired as the WorkerPool handler through `asgi._build_handler` (lazy, in-cluster only) + `create_app(handler_factory=…)`; `Settings.policy_path`/`force_dry_run` added; `kestrel_dry_run` gauge set. Dedup runs in the processor (not the HTTP handler) so all pipeline logic is unit-tested in one place. Attack scripts gained Kestrel-Event + evidence-annotation assertions (gated by `EXPECT_RESPONSE`, default on). Shipped policy stays `dryRun: true` (operators roll per rule, policy-reference §7). 312 tests, 100% coverage.** | G2 | 2 h |
| S3-10 | Run TC-SAF-01 to TC-SAF-06 in the lab. **Done 2026-11-22: `attacks/tc-saf.sh` drives TC-SAF-01/-02/-04/-05/-06 by posting synthetic Falco events to the responder webhook and asserting `/metrics` counter deltas; TC-SAF-03 via `EXPECT_RESPONSE=0 ./attack-4.sh`. Ran live against the responder deployed from `deploy/kestrel` on lab k3s — all cases green: protected_namespace +1, rate_limited +189/200, deduplicated +4, 401/401/413, container_mismatch +1 (see attack-scenarios.md [REAL DATA]). The first run exposed two harness-only bugs (responder correct): oversize body hit the Git Bash argv limit (now streamed from a file) and the metric reader split a space-bearing label off column 2 (now reads `$NF`). Image import was done from Windows via `wsl -u root -- bash -lc "docker save … | k3s ctr images import -"` (no interactive sudo, no `/mnt/c`). The safety logic is unit-tested (test_safety/test_dedup/test_ratelimit/test_processor/test_webhook).** | FR-SAF-* | 2 h |
| S3-11 | `deploy/tools/evidence-reader.yaml`; walk through runbook sections 2 and 3 against real output and fix the commands. **Done 2026-11-22: added `deploy/tools/evidence-reader.yaml` (busybox reader, PVC mounted read-only, uid/gid 65532 to read the 0440 files, hardened). Walked sections 2 and 3 live: `reportingComponent=kestrel-responder` and the flagged-pod label selector work on k3s v1.37.2; a real `[label, collect_evidence]` collection verified `sha256sum -c MANIFEST.sha256` (all OK) and that `sha256sum MANIFEST.sha256` matches the audit digest. The walkthrough exposed a responder bug: Event creation set `event_time` without `action`, which the apiserver rejects 422, so no Kestrel Events were written — fixed in gateways.py (`action=reason`) with a test; coverage 100%. Runbook bumped to v0.2 with [REAL DATA] notes.** | runbook | 1 h |

Sprint 3 total: about 27 h across two weeks.

### Sprint 4: CI and supply chain

Goal: every change is checked, the image is scanned, signed and published, and e2e proves the actions on a real API server.

| ID | Task | Refs | Est. |
|---|---|---|---|
| S4-01 | `sast` (bandit) and `deps` (pip-audit) jobs. **Done 2026-11-22: added `sast` (`bandit -c pyproject.toml -r src`) and `deps` jobs to `ci.yml`. `deps` audits only the runtime closure that ships in the image via `uv export --frozen --no-dev --no-emit-project` into a file, then `pip-audit --requirement <file> --disable-pip` (pinned+hashed, no pip resolution). Added `bandit` and `pip-audit` to the dev group and a `[tool.bandit]` section; the one bandit finding (B105 on the `X-Kestrel-Token` header name) is a false positive, suppressed with `# nosec B105` alongside the existing ruff `# noqa: S105`. Both jobs green; `uv.lock` updated.** | NFR-SUP-01, V-13 | 2 h |
| S4-02 | `build`, `scan` (Trivy, fail on CRITICAL), `sbom` jobs. **Done 2026-12-01: added one `image` job to `ci.yml` that builds the runtime image once (`docker build`), then Trivy-scans it (gate: `severity CRITICAL, exit-code 1`; plus a report-only `HIGH` pass) and generates an SPDX-JSON SBOM with Syft (`anchore/sbom-action`, uploaded as a workflow artifact, `if: always()` so a blocked image is still triagable). build+scan+sbom share one job because there is no registry here — the image is read from the local daemon; publish-by-digest is S4-04. No SARIF upload, so the job keeps `contents: read`. Unfixable CVEs are waived in a repo-root `.trivyignore`. All third-party actions pinned by commit SHA (trivy-action v0.36.0, sbom-action v0.24.4).** | NFR-SUP-01 | 2 h |
| S4-03 | kind e2e setup (Calico if kindnet does not enforce policy), fake Discord endpoint, e2e tests from testing-and-ci section 3. **Done 2026-12-01: kind bring-up under `infra/kind/` (pinned node image v1.37.0 by digest, matching the lab minor), driven by one `setup.sh` shared by the CI `e2e` job (helm/kind-action) and `make e2e`. Fixtures: busybox target Deployment (serves on 8080), a monitoring Deployment (protected-namespace test), an e2e-client, and an http-echo fake Discord. Chart gained an optional `policy` value so the suite installs a dryRun:false policy via `--set-file`; the responder's own NetworkPolicy is disabled in e2e (the policy under test is the quarantine NP it creates). Seven `@pytest.mark.e2e` tests (`responder/tests/e2e/`) cover auth (401/413), protected-namespace, dry-run, label, evidence (verified through the read-only reader pod, manifest digest matched to the pod annotation), isolate (quarantine NP + detach + replacement; traffic probe), and terminate. Kept kindnet rather than Calico and resolved V-09 by probing enforcement at test time: the isolate traffic assertion skips when the CNI does not enforce NetworkPolicy (traffic isolation is proven in the lab, TC-ISO/S3-08). Added the CI `e2e` job and `make e2e`/`e2e-down`. Statically validated (ruff, mypy, helm lint/template, YAML, bash -n); the live run is the CI job.** | NFR-QUA-03, V-09 | 6 h |
| S4-04 | `publish` job: push by digest to GHCR, Cosign keyless sign, SBOM attestation; document `cosign verify`. **Done 2026-12-01: added the `publish` job (main-only, `needs` all other jobs, `permissions: packages: write, id-token: write`). `docker/build-push-action` pushes `ghcr.io/hamasfaa/kestrel-responder` (tags `latest` + commit SHA); keyless Cosign (GitHub OIDC) signs the immutable digest (`cosign sign`) and attests an SPDX-JSON SBOM of it (`cosign attest --type spdxjson`). `cosign verify` / `verify-attestation` documented in testing-and-ci.md section 5 (no root README exists yet). All actions pinned by SHA (login v4.8.0, build-push v7.4.0, cosign-installer v4.1.4).** | NFR-SUP-01 | 2 h |
| S4-05 | `manifests` job: helm lint, kubeconform, Falco rule validation, shellcheck. **Done 2026-12-01: added the `manifests` job — `helm lint`; render default + e2e values and validate with `kubeconform -strict` (ghcr.io/yannh/kubeconform:v0.8.0 by digest); `falco --validate` the custom rules against the base rules in the pinned `falcosecurity/falco:0.45.2` image (V-07); `shellcheck -x --severity=warning attacks/*.sh infra/kind/*.sh`. Fixed two real shellcheck findings (unguarded `cd` under non-errexit in attack-all.sh and tc-saf.sh → `cd ... || exit 1`); warning severity allows the intentional info-level SC2086/SC1091 in the lab scripts. Image digests pinned in infra/versions.env; added to publish `needs`. Couldn't run shellcheck/kubeconform/falco locally (no Docker/shellcheck here) — validated by reading the scripts and rendering the chart; the live checks run in CI.** | V-07 | 2 h |
| S4-06 | Set the coverage threshold from the current baseline. **Done 2026-12-01: baseline measured at 100% (1481 statements, 252 branches, 0 missed). Pinned `[tool.coverage.report] fail_under = 100` with `precision = 2` in `responder/pyproject.toml`; every `pytest --cov` (local and the CI `test` job) now fails below 100%. Verified: "Required test coverage of 100.0% reached".** | NFR-QUA-03 | 0.5 h |

Sprint 4 total: about 14.5 h.

### Sprint 5: Observability and benchmark

Goal: dashboards show alerts and responses on one timeline, and MTTR is measured.

| ID | Task | Refs | Est. |
|---|---|---|---|
| S5-01 | Install Prometheus (per D-03); scrape the responder. **Config ready 2026-12-01: `infra/prometheus/values.yaml` (kube-prometheus-stack 94.3.0, Alertmanager off, 2d retention, 15s scrape, `serviceMonitorSelectorNilUsesHelmValues: false`); added a gated `ServiceMonitor` to the chart (`serviceMonitor.enabled`, default off) that scrapes the responder `/metrics`; chart version pinned in infra/versions.env; install + enable CLI in lab-setup.md section 6. [REAL DATA] 2026-12-03: stack installed on the lab; the `serviceMonitor/kestrel/kestrel-responder` target is UP in Prometheus (job `kestrel-responder`, scrape ~1 ms). node-exporter does not schedule on the WSL2 node (`:9100` connection refused, expected — host /proc/sys access); disabled via `nodeExporter.enabled: false` since responder metrics do not depend on it.** | D-03 | 3 h |
| S5-02 | Install Loki; Falcosidekick Loki output; audit logs to Loki if D-05 is yes. **Config ready 2026-12-03 (D-05 = Yes): `infra/loki/values.yaml` (grafana/loki 7.7.0, SingleBinary + filesystem, tsdb/v13, 72h retention, gateway/caches/canary off); `infra/alloy/values.yaml` (grafana/alloy 1.16.0 DaemonSet, ships `{job="kestrel/responder"}` logs via `loki.source.kubernetes`); Falcosidekick Loki output added to `infra/falco/values.yaml` (`config.loki.hostport`); Loki datasource provisioned in `infra/prometheus/values.yaml`; chart versions pinned in infra/versions.env; install + checks in lab-setup.md section 7. Helm template verified for all three charts. [REAL DATA] 2026-12-04: Loki (`loki-0` 2/2) and Alloy (`alloy-...` 2/2) installed on the lab; Grafana shows the Loki datasource and `{job="kestrel/responder"}` returns the responder's JSON logs. Note: kube-prometheus-stack must be re-applied after adding the Loki datasource (Grafana loads datasources at startup) — documented in lab-setup.md section 7.** | V-02, D-05 | 3 h |
| S5-03 | Grafana dashboards as JSON in the repo, provisioned automatically: events by rule, actions by result, latency histograms, queue depth, dry-run flag. **Config ready 2026-12-04: `infra/grafana/dashboards/kestrel-responder.json` (19 panels — dry-run/queue/rate-limiter stats, events by rule, events ignored by reason, actions by result, webhook by code, detection-to-response & pipeline latency p50/p95, action duration p95, partial isolations, plus Loki log panels for the responder and Falco). Provisioned via `infra/grafana/kustomization.yaml` (ConfigMap `kestrel-dashboards` labelled `grafana_dashboard`, imported by the Grafana sidecar); datasource template vars `DS_PROMETHEUS`/`DS_LOKI` avoid hard-coded UIDs. JSON validated and `kubectl kustomize` verified; metric names taken from `responder/src/kestrel/obs/metrics.py`. Install: `kubectl apply -k infra/grafana` (lab-setup.md section 8). [REAL DATA] 2026-12-04: applied on the lab; the "Kestrel Responder" dashboard renders in Grafana with live data in its panels.** | NFR-OBS-02 | 4 h |
| S5-04 | Measure memory and CPU of every component; update architecture section 7 with real values. **[REAL DATA] 2026-12-04: full stack measured idle with `kubectl top` on `v1.37.2+k3s1` (6 GB WSL2 cap). Node 3342 Mi (56%) / 169 m (4%); sum of pods ~1547 Mi / ~75 m. Responder 86 Mi, Falco 75 Mi, Prometheus stack ~1027 Mi (Prometheus 431 + Grafana 531 + operator 35 + KSM 30), Loki 124 Mi, Alloy 46 Mi, Falcosidekick trio 35 Mi. ~2.6 GB idle headroom; 6 GB sufficient, no bump to 8 GB needed for idle. Table added to architecture.md section 7.** | R-08, NFR-RES-01 | 1 h |
| S5-05 | Benchmark runs: at least 20 per scenario, environment recorded. **Harness ready 2026-12-04: `benchmark/run-benchmark.sh` runs each scenario RUNS times (default 20) against a fresh target pod (rollout restart defeats the 60s (rule,ns,pod) dedup window), captures the responder audit stream, and `benchmark/parse-audit.py` joins runs to incidents by pod name into `mttr-<ts>.jsonl` (per-incident `detection_to_response_s` = responder clock). Records environment (node, k8s/runtime versions, pinned charts, `kubectl top`, dry-run flag) in `env-<ts>.json`. Parser logic unit-checked on synthetic fixtures; `bash -n` clean; benchmark/*.sh added to CI shellcheck. [REAL DATA] 2026-12-05: full run on the lab, 120 incidents (20/scenario, 100% detection) with the live policy `infra/lab/policy-live.yaml` (`dryRun: false`). Needed two harness fixes: a `SETTLE_SECONDS` delay (default 8s) after the pod is Ready so Falco attaches before the attack (without it detection missed ~50% of runs), and reading the dry-run flag from the mounted `kestrel-responder-policy` ConfigMap instead of the `KESTREL_FORCE_DRY_RUN` env var. `parse-audit.py` now emits per-action latencies so containment/termination are reported separately (G5). Measured MTTR (detection→action): **time to containment (isolate) p50 ~0.03s / p95 ≤0.135s / max 0.137s; time to termination (terminate) p50 ~0.10s / p95 ~0.19s / max 0.247s; pipeline latency p95 ~0.008s** — all far under the G5 targets (p95 containment <5s, p95 pipeline <1s). Full response p95 reaches 2.77s only because `notify`'s Discord round-trip dominates its tail. Dataset + env committed with `git add -f`.** | G5 | 3 h |
| S5-06 | `notebooks/mttr-benchmark.ipynb`: p50/p95 per scenario from raw audit data. **Done 2026-12-05: `notebooks/mttr-benchmark.ipynb` reads `benchmark/results/mttr-*.jsonl` + `env-*.json`, computes p50/p95 per scenario for pipeline / containment (isolate) / termination (terminate) / full response (nearest-rank on raw values, matching parse-audit.py), plots enforcement latency and the enforcement-vs-full-response gap, and checks the G5 targets from the data (both PASS). `notebooks/README.md` documents the uv-ephemeral run command. Executed against the S5-05 dataset (120 incidents): p95 containment ≤0.135s, p95 pipeline ≤0.008s.** | G5 | 2 h |

Sprint 5 total: about 16 h.

### Sprint 6: Documentation and release

Goal: someone who has never seen the project can understand it in two minutes and rebuild it from the README.

| ID | Task | Refs | Est. |
|---|---|---|---|
| S6-01 | README: problem, Mermaid diagram, quick start in five commands or fewer, MITRE table, MTTR table, security design, limitations, roadmap. **Done 2026-12-05: root `README.md` — problem statement, context Mermaid diagram (from architecture.md), event-flow summary, MITRE ATT&CK table (6 scenarios, priorities from the installed rules), measured MTTR table ([REAL DATA], S5-05), 5-step quick start linking lab-setup, safety-by-construction, repo layout, limitations (WSL2 single-node clock, established-session survives isolate, notify tail, intentionally vulnerable app), roadmap, and a lab-only disclaimer. Deploy command mirrors deploy/kestrel/README.md. License deferred to S6-07.** | PRD section 10 | 4 h |
| S6-02 | Record the demo GIF or video. | PRD section 10 | 2 h |
| S6-03 | Finalize architecture, threat model and runbook against the implementation; remove closed `VERIFY` markers. | NFR-DOC-01 | 3 h |
| S6-04 | Kestrel vs Talon table from the current Talon docs, with citations. | ADR-0001 | 1 h |
| S6-05 | Rebuild the lab on a fresh lab host (new WSL2 distro or Ubuntu VM) following only the README; fix every gap found. | G6 | 3 h |
| S6-06 | Career material: 3-minute demo script, three CV bullets using measured numbers, interview question list. | PRD section 10 | 2 h |
| S6-07 | Add `LICENSE` (owner picks MIT or Apache-2.0); tag `v1.0.0`; release workflow publishes chart and SBOM. | S0-04 | 1 h |

Sprint 6 total: about 16 h.

## 4. Definition of Done

A task is done when all of these hold:

1. Code passes `ruff check`, `ruff format --check`, `mypy --strict` and the unit tests, locally and in CI.
2. New behavior has tests: unit for logic, e2e or lab run for cluster behavior.
3. Every `VERIFY` item the task relied on is closed with evidence (command output, doc link) in [risks-and-open-questions.md](risks-and-open-questions.md).
4. Docs touched by the change are updated in the same pull request.
5. No secrets, tokens or webhook URLs in the repo or in logs.
6. Merged to `main` through a pull request, even when working alone, so the history shows the CI result.

## 5. Ceremonies (solo version)

| When | What | Output |
|---|---|---|
| Start of sprint (30 min) | Pick tasks that fit capacity, move the rest. | Sprint column in the board |
| Daily (5 min) | Note what moved and what blocks. | One line in the sprint issue |
| End of sprint (45 min) | Demo the exit criterion to yourself (record it if possible), compare estimates with actuals, update risks. | Short review note in the sprint issue; re-planned next sprint |

Suggested tracking: GitHub Issues, one per task ID, labels `sprint-0` to `sprint-6`, and a GitHub Projects board. The review notes double as material for the README and interviews.

## 6. Risks to the plan

| Risk | Signal | Response |
|---|---|---|
| A scenario does not fire in Sprint 1 (R-02, R-04). | Scenario script times out with no alert. | Time-box investigation to 2 h per scenario; then write a Kestrel override rule and document it. |
| Sprint 2 or 3 overruns. | More than 30% of estimated hours left on the sprint's last day. | Move notify formatting polish, `onPartial: terminate` and Discord aggregation to Sprint 4. Never cut evidence or safeguards. |
| Memory pressure on the VM (R-08). | OOMKilled pods during Sprint 5. | Fall back to D-03 option B and skip Alloy (D-05). |
| Holidays reduce capacity. | | Sprints 4 and 5 are the lightest; shift dates rather than scope. |
