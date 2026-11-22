# Kestrel Responder: Detailed Design

Version 0.1 (draft). Requirement IDs refer to [product-requirements.md](product-requirements.md). Policy format is in [policy-reference.md](policy-reference.md).

## 1. Stack

| Concern | Choice | Reason |
|---|---|---|
| Language | CPython 3.13 | Fixed by the runtime image (distroless Debian 13), see [ADR-0006](adr/0006-container-base-image.md). Latest stable (3.15) was traded for a minimal base. |
| HTTP | FastAPI + Uvicorn | Async request handling, Pydantic integration, OpenAPI for free. |
| Validation | Pydantic v2 | Falco payload and policy schemas, strict mode, `extra="forbid"` on policy. |
| Kubernetes | Official `kubernetes` client (sync) run in a bounded thread pool | See [ADR-0004](adr/0004-concurrency-model.md). |
| HTTP client (Discord) | `httpx` | Sync client used from worker threads, explicit timeouts. |
| Metrics | `prometheus_client` | Mounted as an ASGI sub-app at `/metrics`. |
| Logging | stdlib `logging` with a JSON formatter | One JSON object per line on stdout; no extra framework needed. |
| Packaging | `uv` with `uv.lock` committed | Reproducible installs; `uv sync --frozen` in CI and Docker. |

## 2. Runtime model

```mermaid
flowchart LR
    REQ[HTTP request] --> AUTH{secret ok?}
    AUTH -- no --> R401[401]
    AUTH -- yes --> SIZE{body <= limit?}
    SIZE -- no --> R413[413]
    SIZE -- yes --> PARSE{valid payload?}
    PARSE -- no --> R422[422]
    PARSE -- yes --> CTX{ns + pod present?}
    CTX -- no --> IGN[ignored: missing_pod_context] --> R202a[202 ignored]
    CTX -- yes --> DEDUP{seen in window?}
    DEDUP -- yes --> DUP[deduplicated] --> R202b[202 duplicate]
    DEDUP -- no --> Q{queue has room?}
    Q -- no --> R503[503]
    Q -- yes --> ENQ[enqueue incident] --> R202c[202 accepted]
    ENQ --> WRK[worker pool]
```

- One `asyncio.Queue(maxsize=N)` holds incidents.
- `K` async consumer tasks take incidents and hand each one to `asyncio.to_thread` (or a dedicated `ThreadPoolExecutor` of size `K`), where the whole action pipeline runs synchronously. The event loop never blocks on Kubernetes or disk I/O.
- A per-pod lock (`dict[(ns, pod), threading.Lock]` guarded by a global lock, entries evicted when idle) serializes incidents for the same pod (FR-SAF-05).

Defaults (configurable): queue size 256, workers 4, body limit 64 KiB.

## 3. HTTP API

| Method | Path | Auth | Purpose | Responses |
|---|---|---|---|---|
| POST | `/v1/events/falco` | `X-Kestrel-Token` | Falcosidekick webhook | `202` accepted / duplicate / ignored, `401`, `413`, `422`, `503` |
| GET | `/healthz` | none | Liveness: process up and consumer tasks alive | `200` / `503` |
| GET | `/readyz` | none | Readiness: policy loaded, evidence dir writable, last API probe succeeded within 30 s, not shutting down, queue below 90% | `200` / `503` with failing checks listed |
| GET | `/metrics` | none (network-restricted) | Prometheus exposition | `200` |

`202` body: `{"status": "accepted" | "duplicate" | "ignored", "incident_id": "...", "reason": "..."}`. Ignored and duplicate events return `202` so Falcosidekick does not treat them as delivery errors.

Header name `X-Kestrel-Token` is a project choice. Falcosidekick sends it through its webhook custom headers setting (`VERIFY` exact chart key, expected under `falcosidekick.config.webhook`).

Body size is enforced in a small ASGI middleware that checks `Content-Length` and also counts streamed bytes, so a missing or false `Content-Length` cannot bypass it.

## 4. Data model

### 4.1 Falco event (input)

Fields from the brief's verified list. Unknown top-level fields are allowed (Falcosidekick may add fields such as `uuid`); unknown is not an error for input.

```python
class Priority(IntEnum):          # ordered for min-priority comparison
    DEBUG = 0; INFORMATIONAL = 1; NOTICE = 2; WARNING = 3
    ERROR = 4; CRITICAL = 5; ALERT = 6; EMERGENCY = 7

class FalcoEvent(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)
    output: str
    priority: Priority            # parsed case-insensitively from "Critical", "Warning", ...
    rule: str
    time: AwareDatetime           # RFC 3339 with nanoseconds; keep ns for latency math
    source: str
    tags: list[str] = []
    hostname: str | None = None
    output_fields: dict[str, str | int | float | bool | None | list[Any]] = {}
```

Derived accessors: `namespace = output_fields.get("k8s.ns.name")`, `pod = output_fields.get("k8s.pod.name")`, `container_id = output_fields.get("container.id")`. Namespace and pod values must match the Kubernetes DNS-1123 name pattern; anything else is treated as missing context (prevents path traversal through evidence paths).

Python `datetime` has microsecond resolution. Falco times carry nanoseconds. Parse the fractional part manually and keep `time_ns: int` alongside the datetime, so latency histograms are not rounded.

### 4.2 Incident (internal)

```python
@dataclass(frozen=True)
class Incident:
    id: str                       # "inc-20261121T041502Z-3f9a1c2e"
    event: FalcoEvent
    received_ns: int              # time.time_ns() at handler entry
    namespace: str
    pod: str
    container_id: str | None
```

Incident ID: UTC timestamp at receipt plus 8 random hex characters from `secrets.token_hex(4)`.

## 5. Processing pipeline (worker)

Order of checks before any action. Each rejection is audited with a reason and counted in `kestrel_events_ignored_total{reason}`.

1. **Protected namespace** (`protected_namespace`). Mandatory set `{kube-system, falco, kestrel, monitoring}` unioned with the policy's list.
2. **Target namespace** (`namespace_not_targeted`). Must be in `KESTREL_TARGET_NAMESPACES`.
3. **Policy match** (`no_policy_match`). First matching policy rule wins.
4. **Rate limit** (`rate_limited`). Token bucket, global.
5. **Pod lookup** under the per-pod lock: `GET pod`. Not found yields `pod_not_found`.
6. **Container check** (`container_mismatch`). Falco's `container.id` (12 hex chars) must be a prefix of the ID part of one `status.containerStatuses[*].containerID` (`containerd://<64 hex>`). Init and ephemeral container statuses are checked too.
7. Record `pod.metadata.uid` in an `ActionContext`. Every later write uses it.
8. Run the action list in order.

### 5.1 Action contract

```python
class ActionResult(StrEnum):
    SUCCESS = "success"; FAILED = "failed"; SKIPPED = "skipped"
    DRY_RUN = "dry_run"; PARTIAL = "partial"

@dataclass(frozen=True)
class Outcome:
    action: str
    result: ActionResult
    detail: str
    started_ns: int
    finished_ns: int
    data: Mapping[str, str] = field(default_factory=dict)   # e.g. {"manifest_sha256": "..."}

class Action(Protocol):
    name: ClassVar[str]
    def run(self, ctx: ActionContext, prior: Sequence[Outcome]) -> Outcome: ...
```

`ActionContext` carries the incident, the pod snapshot, pod UID, effective dry-run flag, and injected ports: `PodGateway`, `NetworkPolicyGateway`, `EventRecorder`, `EvidenceStore`, `Notifier`, `Clock`. Gateways wrap the Kubernetes client so tests can substitute fakes; the raw `CoreV1Api` never leaves the `k8s/` package.

Each action has a timeout (default 10 s, evidence 30 s), passed to the client through `_request_timeout`. A timeout yields `FAILED`.

### 5.2 Dependency rules between actions

| If this failed or was skipped | Then |
|---|---|
| `collect_evidence` | `terminate` is `SKIPPED` with detail `evidence_unavailable`. |
| `isolate` | Later actions still run. Termination is stronger containment. |
| `label` | Later actions still run. `isolate` applies its own label. |
| `notify` | Nothing depends on it. |

Validation in [policy-reference.md](policy-reference.md) rejects lists where `terminate` is not preceded by `collect_evidence`.

## 6. Actions

All writes are skipped in dry-run; the action returns `DRY_RUN` with the exact patch or object it would have sent in `detail`.

### 6.1 `label`

- Strategic merge patch on the pod:
  - label `kestrel.io/flagged: "true"`
  - annotations `kestrel.io/incident-id`, `kestrel.io/rule`, `kestrel.io/detected-at` (event time, RFC 3339)
- Idempotent: patching the same values twice is a no-op. If the pod already carries a different incident ID, the annotation keeps a comma-separated history capped at 10 entries.
- Why `flagged` and not `quarantine`: if `label` set the quarantine label, a scenario 1 response (notify + label only) would silently isolate the pod whenever the namespace already had a quarantine NetworkPolicy. The quarantine label belongs to `isolate` alone.

### 6.2 `isolate`

Detailed reasoning in [ADR-0005](adr/0005-quarantine-under-additive-networkpolicy.md).

1. Ensure NetworkPolicy `kestrel-quarantine` exists in the namespace: `podSelector: {matchLabels: {kestrel.io/quarantine: "true"}}`, `policyTypes: [Ingress, Egress]`, no ingress or egress rules. `GET`, then `CREATE` on 404; `409 AlreadyExists` counts as success. The responder never updates or deletes this object.
2. Detach the pod (default on, `isolate.detach: true`): store current non-`kestrel.io/` labels as JSON in annotation `kestrel.io/original-labels`, then patch the pod so those labels are removed and `kestrel.io/quarantine: "true"` is added. Effects:
   - Pod leaves every Service's endpoints (no more inbound traffic through Services).
   - Pod no longer matches allow-NetworkPolicies that select on app labels.
   - Owning ReplicaSet orphans the pod and creates a clean replacement, so availability is preserved while the suspicious pod stays alive for investigation.
   - Use a JSON patch with a `test` op on `metadata.uid` so the patch fails if the pod was replaced.
3. Residual check: list NetworkPolicies in the namespace and evaluate each `podSelector` against the pod's new labels (empty selector matches all; `matchLabels` and `matchExpressions` implemented for `In`, `NotIn`, `Exists`, `DoesNotExist`). Any policy other than `kestrel-quarantine` that still selects the pod and has allow rules makes the result `PARTIAL` with the policy names in `detail`, emits Event `KestrelIsolationPartial`, and increments `kestrel_isolation_partial_total`.
4. With `detach: false`, the label removal in step 2 is skipped (only the quarantine label is added); the residual check is still performed.

Limitation tracked as FR-ACT-08: established TCP connections may survive because of conntrack. Verified by TC-ISO-02.

### 6.3 `collect_evidence`

Layout on the PVC (mounted at `/evidence`):

```
/evidence/<namespace>/<pod>/<incident-id>/
├── falco-event.json         # raw payload as received
├── pod.json                 # GET pod, full object incl. status
├── events.json              # LIST events, fieldSelector involvedObject.name=<pod>,involvedObject.uid=<uid>
├── logs/
│   ├── <container>.log            # current, limit_bytes
│   └── <container>.previous.log   # previous=True; absent if none (recorded in collection.json)
├── collection.json          # collector version, start/end, truncation flags, per-item errors, pod UID, node
└── MANIFEST.sha256          # "<sha256>  <relative path>" lines, sha256sum -c compatible
```

- Written to `/evidence/.tmp/<incident-id>/` first, files `fsync`ed, then `os.rename` to the final path, so a partial collection never looks complete.
- File mode `0o440`, directory `0o550` after rename.
- Limits: per-log `limit_bytes` (default 5 MiB), total incident budget (default 50 MiB), wall-clock timeout 30 s. Truncation is recorded, not hidden.
- A `400` from the previous-log call (no previous container) is recorded as `not_available`, not a failure.
- `MANIFEST.sha256` itself is hashed. That digest goes into: the `Outcome.data`, the audit record, pod annotation `kestrel.io/evidence-sha256` (if the pod still exists), the Kubernetes Event message, and the Discord summary. Copies outside the PVC let an analyst detect tampering with the manifest.
- Evidence is sensitive (pod env values, log content). Only the responder and the runbook's read-only reader pod mount the PVC.

### 6.4 `terminate`

- Skipped if `collect_evidence` did not succeed in this incident, or if the pod is gone (`SKIPPED`, `pod_not_found`).
- `DELETE pod` with `V1DeleteOptions(preconditions=V1Preconditions(uid=<recorded uid>))` and the pod's default grace period. A UID mismatch returns `409` and is reported as `SKIPPED`, `pod_replaced`.
- Owner behavior, documented in README and runbook:
  - Pod owned by a ReplicaSet and still attached: the controller creates a new pod from the image. If the vulnerability is in the image, the new pod is exploitable again. Termination removes the attacker's foothold, not the root cause.
  - Pod detached by `isolate`: the replacement already exists; deleting the orphan does not trigger another.
  - Bare pod: gone for good.

### 6.5 `notify`

- POST to the Discord webhook URL read from a mounted Secret file. Never logged.
- Content summarizes outcomes of the actions that ran before it, so policies put `notify` last.
- Payload sets `allowed_mentions: {"parse": []}` and places attacker-controlled text (command line, file names) inside code blocks with backticks escaped and length capped (500 characters).
- Discord `429` responses: honor `retry_after` once if under 5 s, otherwise fail and audit.

## 7. Safeguards

| Safeguard | Implementation | Notes |
|---|---|---|
| Deduplication | Key `(rule, namespace, pod)`. `dict[key, first_seen_monotonic]` behind a `threading.Lock`; expired entries swept on access and by a periodic task. Window from policy `defaults.dedupWindow`. | Runs as the first step of the worker `Processor` (S3-09), before any namespace/policy check or action, so duplicates are dropped and counted (`kestrel_events_deduplicated_total`) without acting. |
| Rate limit | Token bucket, defaults capacity 10, refill 10 per minute. Consumed per incident at step 4. | Rate-limited incidents get audit and metric only. A single Discord message per minute reports the count of rate-limited incidents. |
| Protected namespaces | Hardcoded floor + policy list, checked first. | Also no RBAC in those namespaces. |
| Target allowlist | `KESTREL_TARGET_NAMESPACES` must match the Helm value that renders RoleBindings. | Mismatch shows as `403` audit failures; startup logs both lists. |
| Dry-run | Effective dry-run is `true` if any of: `KESTREL_FORCE_DRY_RUN=true`, `defaults.dryRun: true`, or the matched rule's `dryRun: true`. No layer can turn it off when another turns it on. | Default `true` in the shipped policy. |
| Per-pod lock | See section 2. | Prevents terminate racing evidence collection from a second incident. |
| UID preconditions | All pod writes after lookup are pinned to the recorded UID. | Prevents acting on a recreated pod with the same name (StatefulSets). |

## 8. Audit record

One JSON line per action, plus one per rejected incident, with `"log_type": "audit"` so log pipelines can split audit from app logs.

```json
{
  "ts": "2026-11-21T04:15:03.412345Z",
  "log_type": "audit",
  "incident_id": "inc-20261121T041502Z-3f9a1c2e",
  "event": {"rule": "Drop and execute new binary in container", "priority": "Critical",
            "time": "2026-11-21T04:15:02.981234567Z", "source": "syscall"},
  "target": {"namespace": "vuln-app", "pod": "vulnerable-app-7d9c-abcde",
             "pod_uid": "…", "container_id": "…"},
  "policy_rule": "container-drift",
  "action": "isolate",
  "result": "partial",
  "dry_run": false,
  "detail": "residual allow policies: allow-from-ingress",
  "data": {},
  "latency": {"pipeline_s": 0.084, "detection_to_response_s": 1.932}
}
```

Kubernetes Events (core/v1, `type` Normal or Warning, `reportingComponent: kestrel-responder`):

| Reason | Type | When |
|---|---|---|
| `KestrelFlagged` | Normal | `label` success |
| `KestrelIsolated` | Warning | `isolate` success |
| `KestrelIsolationPartial` | Warning | `isolate` partial |
| `KestrelEvidenceCollected` | Normal | `collect_evidence` success (message includes manifest digest) |
| `KestrelTerminated` | Warning | `terminate` success. Attached to the pod being deleted; it remains queryable in the namespace. |
| `KestrelActionFailed` | Warning | any `failed` |
| `KestrelDryRun` | Normal | any `dry_run` (one Event per incident, listing intended actions) |

Event creation failures are logged but never fail the action.

## 9. Metrics

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `kestrel_events_received_total` | Counter | `rule`, `priority` | Valid, authenticated events. |
| `kestrel_events_deduplicated_total` | Counter | `rule` | Dropped as duplicates. |
| `kestrel_events_ignored_total` | Counter | `reason` | Rejections from section 5 and FR-ING-04. |
| `kestrel_events_dropped_total` | Counter | `reason` (`queue_full`, `shutdown`) | Never processed. |
| `kestrel_webhook_requests_total` | Counter | `code` | Includes `401`, `413`, `422`. A rise in `401` is a spoofing signal. |
| `kestrel_actions_total` | Counter | `action`, `result` | Every outcome. |
| `kestrel_isolation_partial_total` | Counter | none | Residual allow policy detected. |
| `kestrel_pipeline_latency_seconds` | Histogram | `rule` | `received_ns - event.time_ns`. |
| `kestrel_detection_to_response_seconds` | Histogram | `action`, `rule` | `outcome.finished_ns - event.time_ns`, recorded for `success` and `partial`. |
| `kestrel_action_duration_seconds` | Histogram | `action` | Time inside the action. |
| `kestrel_queue_depth` | Gauge | none | Current queue size. |
| `kestrel_rate_limiter_tokens` | Gauge | none | Remaining tokens. |
| `kestrel_dry_run` | Gauge | none | 1 when global dry-run is active. |

Histogram buckets: 0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30, 60 seconds. `rule` label cardinality is bounded by the installed rule set. Pod and namespace are never labels.

## 10. Configuration

Environment variables (all prefixed `KESTREL_`, loaded with `pydantic-settings`):

| Variable | Default | Purpose |
|---|---|---|
| `POLICY_PATH` | `/etc/kestrel/policy.yaml` | Policy file from ConfigMap. |
| `WEBHOOK_TOKEN_FILE` | `/var/run/secrets/kestrel/webhook-token` | Shared secret, from Secret volume. |
| `DISCORD_WEBHOOK_URL_FILE` | `/var/run/secrets/kestrel/discord-url` | Optional; notify fails cleanly if absent. |
| `TARGET_NAMESPACES` | (required) | Comma-separated. |
| `EVIDENCE_DIR` | `/evidence` | PVC mount. |
| `FORCE_DRY_RUN` | `false` | Can force dry-run on, never off. |
| `QUEUE_SIZE` / `WORKERS` | `256` / `4` | |
| `MAX_BODY_BYTES` | `65536` | |
| `LOG_LEVEL` | `INFO` | |
| `PORT` | `8080` | App and metrics on one port; NetworkPolicy restricts sources. |

Secrets come from files, not env vars, so they do not appear in `kubectl describe` or crash dumps of the environment.

Policy changes take effect on restart. The Helm chart adds a checksum annotation of the ConfigMap to the pod template so `helm upgrade` rolls the pod. No hot reload in v1: it keeps policy state simple to reason about and audit.

## 11. Code layout

```
responder/
├── pyproject.toml
├── uv.lock
├── Dockerfile
├── src/kestrel/
│   ├── __init__.py
│   ├── main.py              # app factory, lifespan (start/stop workers), signal handling
│   ├── config.py            # Settings (pydantic-settings)
│   ├── logging.py           # JSON formatter, audit logger
│   ├── metrics.py           # metric objects, registry
│   ├── api/
│   │   ├── webhook.py       # POST /v1/events/falco
│   │   ├── health.py        # /healthz, /readyz
│   │   └── middleware.py    # body size limit
│   ├── models/
│   │   ├── falco.py         # FalcoEvent, Priority
│   │   ├── incident.py
│   │   └── policy.py        # Policy schema + validators
│   ├── policy/
│   │   ├── loader.py
│   │   └── engine.py        # match(event) -> PolicyRule | None
│   ├── pipeline/
│   │   ├── dedup.py
│   │   ├── ratelimit.py
│   │   ├── locks.py         # per-pod locks
│   │   └── worker.py        # checks + action runner
│   ├── actions/
│   │   ├── base.py          # Action Protocol, Outcome, ActionContext
│   │   ├── label.py
│   │   ├── isolate.py
│   │   ├── selectors.py     # label selector evaluation for residual check
│   │   ├── evidence.py
│   │   ├── terminate.py
│   │   └── notify.py
│   └── k8s/
│       ├── client.py        # builds ApiClient (in-cluster config)
│       ├── gateways.py      # PodGateway, NetworkPolicyGateway, EventRecorder (Protocols + impls)
│       └── errors.py        # ApiException -> domain errors
└── tests/
    ├── unit/
    └── fakes/               # in-memory gateways
```

## 12. Container image

- Stage 1 (`builder`): Python base with `uv`, `uv sync --frozen --no-dev --no-editable` into `/app/.venv`.
- Stage 2 (`runtime`): minimal base, copy `/app/.venv` and source only. Base image choice in [ADR-0006](adr/0006-container-base-image.md).
- Pod security context: `runAsNonRoot: true`, fixed UID/GID (for example 65532), `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`. Writable paths: `/evidence` (PVC), `/tmp` (emptyDir, size-limited).
- Liveness `/healthz`, readiness `/readyz`, `terminationGracePeriodSeconds: 30`.
