# Architecture

Version 0.1 (draft). Requirement IDs refer to [product-requirements.md](product-requirements.md).

## 1. Context

```mermaid
flowchart LR
    subgraph attacker_ns["ns: attacker"]
        ATK[attack runner pod<br/>listeners, payload server, fake pool]
    end
    subgraph vuln_ns["ns: vuln-app"]
        APP[vulnerable-app<br/>Deployment, ClusterIP]
        QNP[(NetworkPolicy<br/>kestrel-quarantine)]
    end
    subgraph falco_ns["ns: falco"]
        F[Falco DaemonSet<br/>modern_ebpf]
        FS[Falcosidekick]
        FSUI[Falcosidekick UI]
    end
    subgraph kestrel_ns["ns: kestrel"]
        R[Kestrel Responder<br/>FastAPI + workers]
        PVC[(evidence PVC)]
    end
    subgraph mon_ns["ns: monitoring"]
        P[Prometheus]
        L[Loki]
        G[Grafana]
    end
    API[Kubernetes API server]
    D[Discord]

    ATK -- exploit HTTP --> APP
    APP -. syscalls .-> F
    F -- alerts --> FS
    FS --> FSUI
    FS --> L
    FS -- raw alert --> D
    FS -- webhook + shared secret --> R
    R -- label / isolate / evidence / delete --> API
    API --> QNP
    R --> PVC
    R -- response summary --> D
    P -- scrape /metrics --> R
    G --> P
    G --> L
```

The responder is the only custom service. Everything else is an upstream component installed from a pinned Helm chart.

## 2. Components

| Component | Namespace | Source | Role |
|---|---|---|---|
| k3s | lab host: WSL2 Ubuntu ([ADR-0007](adr/0007-wsl2-as-lab-host.md)) or Ubuntu VM | Official install script (docs.k3s.io), version from `infra/versions.env` (`v1.37.2+k3s1`), Traefik disabled in `infra/k3s/config.yaml` | Single-node cluster. Embedded kube-router (`v2.11.1-k3s1`) network policy controller enforces NetworkPolicy. |
| Falco | `falco` | Helm `falcosecurity/falco` (0.45.x), `driver.kind=modern_ebpf` | Syscall detection. Loads stable rules plus `kestrel_rules.yaml`. |
| Falcosidekick | `falco` | Same chart, `falcosidekick.enabled=true` | Fans alerts out to UI, Loki, Discord (raw) and the responder webhook. |
| Falcosidekick UI | `falco` | Same chart, `falcosidekick.webui.enabled=true` | Alert browsing for the demo. |
| Kestrel Responder | `kestrel` | This repo, image in GHCR | Policy evaluation and response actions. |
| Evidence PVC | `kestrel` | k3s `local-path` StorageClass | Evidence storage, ReadWriteOnce. |
| Prometheus | `monitoring` | Helm `kube-prometheus-stack`, Alertmanager disabled (D-03) | Metrics, including responder histograms. |
| Loki | `monitoring` | Helm `grafana/loki`, single binary, filesystem storage | Stores Falco alerts from Falcosidekick. |
| Grafana | `monitoring` | Helm chart, dashboards provisioned from repo JSON | Dashboards. |
| vulnerable-app | `vuln-app` | This repo | Target with command injection. |
| attack runner | `attacker` | This repo | Reverse shell listener, payload HTTP server, fake mining pool. |

Falco chart keys from the brief that are verified: `collectors.containerEngine.engines.cri.sockets` (default already contains the k3s containerd socket), `falcosidekick.enabled`, `falcosidekick.webui.enabled`, `tty=true`. All other chart keys (webhook address, custom headers, Loki host, Discord URL, minimum priority) are `VERIFY` with `helm show values` before use.

## 3. Event flow

```mermaid
sequenceDiagram
    autonumber
    participant A as Attacker pod
    participant V as vulnerable-app
    participant F as Falco
    participant S as Falcosidekick
    participant H as Responder HTTP
    participant W as Responder worker
    participant K as K8s API
    participant E as Evidence PVC
    participant D as Discord

    A->>V: HTTP request with injected command
    V->>V: shell spawns, syscalls
    F->>S: alert (rule, priority, time, output_fields)
    S->>H: POST /v1/events/falco + secret header
    H->>H: auth, size check, schema, dedup
    H-->>S: 202 {incident_id}
    H->>W: enqueue incident
    W->>W: target/protected ns checks, policy match, rate limit
    W->>K: GET pod (verify container.id, record UID)
    W->>K: PATCH pod labels (label)
    W->>K: ensure NetworkPolicy, PATCH pod (isolate)
    W->>K: GET logs, LIST events
    W->>E: write files + MANIFEST.sha256 (collect_evidence)
    W->>K: DELETE pod with UID precondition (terminate)
    W->>K: POST Event per action
    W->>D: response summary (notify)
```

The webhook handler does only cheap, in-memory work and returns. All Kubernetes and file I/O happens in workers. See [ADR-0004](adr/0004-concurrency-model.md).

## 4. Namespaces and trust zones

| Namespace | Trust | Kestrel may act here | Notes |
|---|---|---|---|
| `vuln-app` | Untrusted workload | Yes (target) | Only namespace with a responder RoleBinding in v1. |
| `attacker` | Hostile | No | Attack tooling. Not a target: keeping the attacker alive is needed for scenarios. |
| `kestrel` | Trusted | No (protected) | Responder, evidence. |
| `falco` | Trusted | No (protected) | Detection stack. |
| `monitoring` | Trusted | No (protected) | Observability. |
| `kube-system` | Trusted | No (protected) | Cluster components. |

Protection is enforced twice: the responder refuses events from protected namespaces in code, and RBAC grants nothing there. A policy mistake cannot bypass RBAC.

## 5. Repository layout (proposed)

```
kestrel/
├── infra/
│   ├── k3s/                 # install script, pinned version, config.yaml
│   ├── falco/               # values.yaml, rules/kestrel_rules.yaml
│   └── observability/       # prometheus, loki, grafana values; dashboards/*.json
├── deploy/
│   ├── kestrel/             # Helm chart for the responder (D-04)
│   └── tools/               # evidence-reader pod and other runbook helpers
├── responder/               # Python package (src layout), pyproject.toml, uv.lock, Dockerfile
├── apps/
│   ├── vulnerable-app/      # INTENTIONALLY VULNERABLE, LAB ONLY
│   └── attacker/            # listener / payload server / fake pool image
├── attacks/                 # scenario scripts, Makefile targets
├── tests/e2e/               # kind-based end-to-end tests
├── notebooks/               # MTTR analysis (.ipynb)
├── docs/
└── .github/workflows/
```

A Helm chart for the responder is recommended because the RoleBinding must be rendered once per target namespace from a list value. Kustomize can do this but needs one overlay per namespace.

## 6. Responder RBAC

One `Role` + `RoleBinding` per target namespace, bound to ServiceAccount `kestrel/kestrel-responder`.

| API group | Resource | Verbs | Used by | Change vs brief |
|---|---|---|---|---|
| `""` | `pods` | get, list, patch, delete | all actions | none |
| `""` | `pods/log` | get | collect_evidence | none |
| `""` | `events` | create, list | audit Events; evidence (related events) | **adds `list`**: brief listed only `create`, but collecting related events requires listing them |
| `networking.k8s.io` | `networkpolicies` | get, list, create | isolate | **adds `list`**: needed to detect residual allow policies (ADR-0005) |

Not granted: `pods/exec`, `pods/ephemeralcontainers`, `secrets`, any cluster-scoped resource, `watch`. The responder's own namespace needs no Role: it reads its config from mounted files.

`automountServiceAccountToken` is enabled only for the responder. All other lab workloads except the deliberately weak vulnerable app set it to `false`.

## 7. Resource budget (8 GB lab host)

The first table is the **budget allocation**; the second is the **[REAL DATA] measurement** of the full stack running on the lab. Requests and limits in values files follow the budget.

On WSL2 the cap is set in `%UserProfile%\.wslconfig` (currently `memory=6GB`, `processors=4`, `swap=4GB`), raised to 8 GB for the Sprint 5 benchmark if needed.

**First measurement** (spike 0001, idle, k3s + Falco only): node 970 Mi in use; Falco 72 Mi, metrics-server 17 Mi, CoreDNS 11 Mi, local-path provisioner 7 Mi.

| Component | Memory limit budget | Notes |
|---|---|---|
| OS + k3s server | 1.5 GB | Includes containerd, kube-router, CoreDNS, local-path provisioner. |
| Falco | 512 MB | modern_ebpf; tune `syscall_buf_size_preset` only if needed (`VERIFY`). |
| Falcosidekick + UI (+ its Redis) | 384 MB | UI requires Redis in recent charts (`VERIFY`). |
| Prometheus | 1 GB | Short retention (for example 2 days), scrape interval 15 s. |
| Loki | 512 MB | Single binary, filesystem. |
| Grafana | 256 MB | |
| Kestrel Responder | 256 MB | Single replica. |
| vulnerable-app + attacker | 256 MB | |
| Headroom | about 2.3 GB | Page cache, spikes, kubectl, builds. |

**[REAL DATA] (S5-04, 2026-12-04, `v1.37.2+k3s1`, full stack idle, `kubectl top`).** WSL2 capped at 6 GB. Memory is per-pod (sum of all containers, so Grafana/Prometheus include their config-reloader and dashboard/datasource sidecars). node-exporter is disabled on WSL2 (S5-01).

| Component (pods) | Memory | CPU | Notes |
|---|---|---|---|
| Kestrel Responder | 86 Mi | 2 m | Limit 256 Mi; single replica. |
| Falco | 75 Mi | 8 m | modern_ebpf DaemonSet; limit 512 Mi. |
| Falcosidekick + UI + Redis | 35 Mi | 4 m | 12 + 9 + 14 Mi. |
| Prometheus stack | 1027 Mi | 42 m | Prometheus 431, Grafana 531, operator 35, kube-state-metrics 30 Mi. The two big consumers. |
| Loki | 124 Mi | 6 m | SingleBinary + filesystem; limit 512 Mi. |
| Alloy | 46 Mi | 3 m | DaemonSet; limit 128 Mi. |
| vulnerable-app + attacker | 59 Mi | 3 m | 39 + 20 Mi. |
| k3s system (kube-system pods) | 88 Mi | 7 m | metrics-server 36, CoreDNS 34, local-path 18 Mi. |
| **Sum of pods** | **~1547 Mi** | **~75 m** | |
| **Node total** | **3342 Mi (56%)** | **169 m (4%)** | Non-pod remainder (~1.8 GB) is the k3s server, containerd, kubelet, kernel and page cache. |

Idle headroom at 6 GB is ~2.6 GB. The stack fits; 6 GB does not need raising to 8 GB for idle. The Prometheus stack (Prometheus + Grafana, ~1 GB together) dominates — the first place to cut if the benchmark (S5-05) runs tight. CPU is a non-issue at idle (4 %).

Prometheus packaging (decided in D-03: option A, with option B as the fallback if the stack exceeds the memory budget):

- **Option A (chosen): `kube-prometheus-stack` with Alertmanager disabled.** Gives ServiceMonitor CRDs and the Grafana dashboard sidecar for provisioning from ConfigMaps. Costs more memory (operator, kube-state-metrics, node-exporter).
- **Option B: `prometheus-community/prometheus` + standalone Grafana chart.** Lighter, scrape config by annotations, dashboards provisioned through the Grafana chart's dashboard providers.

## 8. Network model

- Pod CIDR and service CIDR are k3s defaults (`10.42.0.0/16`, `10.43.0.0/16`, verified on `v1.37.2+k3s1`, V-08). NetworkPolicies that need "anything outside the cluster" use `ipBlock` `0.0.0.0/0` with these two ranges in `except`.
- The API server runs on the host network. Inside pods it is reached through the `kubernetes` Service (`10.43.0.1:443`), which is DNATed to the node IP on port 6443. **[REAL DATA] S3-07 (2026-11-22, `v1.37.2+k3s1`): kube-router evaluates egress _after_ DNAT.** A probe pod carrying the responder's label, with the responder NetworkPolicy applied, could not reach the API server while egress allowed only TCP 443 (the Service port): both `https://kubernetes.default.svc` and `https://<nodeIP>:6443` failed with connect-refused, DNS still worked, and TCP 80 was blocked (enforcement confirmed). Adding an egress rule for TCP 6443 (the post-DNAT port) restored access (HTTP 401 reachable) with TCP 80 still blocked. So the responder egress allows TCP 6443 (`networkPolicy.apiServer`, default `0.0.0.0/0`) for the API server and TCP 443 for Discord; the Service's 443 never appears post-DNAT.
- NetworkPolicy has no FQDN support. Discord egress is allowed as TCP 443 to non-cluster addresses. This is a documented limitation, not a bug.

## 9. Failure modes

| Failure | Effect | Behavior |
|---|---|---|
| Responder down | Alerts still reach UI, Loki and Discord raw channel. No automated response. | Falcosidekick logs webhook errors. Analyst follows runbook manually. |
| Queue full | New events rejected with `503`. | Counter `kestrel_events_dropped_total{reason="queue_full"}` and an alert rule. |
| API server slow or unreachable | Actions time out. | Each action has a timeout; failure is audited; `terminate` does not run if evidence failed. |
| Evidence PVC full | `collect_evidence` fails. | `terminate` skipped; incident notified with failure; readiness reports unhealthy storage. |
| Discord unreachable | No summary. | Notify failure audited; does not block other actions. |
| Policy invalid | Responder never becomes ready. | Previous ReplicaSet keeps running during rollout because the new pod fails readiness. |
| Falco misses event | No incident. | Out of responder scope; covered by detection tests per scenario. |

## 10. Scaling and HA (out of scope for v1)

The responder runs as a single replica. Deduplication, rate limiting and per-pod locks are in memory, and the evidence volume is ReadWriteOnce. Running two replicas would require a shared store (for example Redis or a Lease per pod) and an RWX volume or object storage. This is listed under limitations in the README.
