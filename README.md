# Kestrel — Kubernetes runtime incident responder

Falco tells you a container is doing something malicious. It does not stop the attacker. Kestrel
closes that gap: it receives Falco alerts through Falcosidekick, decides on a response from a
declarative policy, and executes it through the Kubernetes API in a safe, fixed order — **preserve
evidence before anything destructive, contain before terminating, and never touch a protected
namespace**. Every action is audited, idempotent, measurable, and can run in dry-run first.

Measured on the lab: once Falco fires, Kestrel **isolates a pod in ~0.03 s (p95 ≤ 0.14 s) and
terminates it in ~0.1 s (p95 ≤ 0.19 s)** — automated containment well before an analyst could be
paged.

> **Lab project, portfolio piece.** Single-node k3s on WSL2. It ships an *intentionally vulnerable*
> app and attack scripts that run only inside the cluster. Not for production. See
> [Limitations](#limitations).

---

## Contents

- [What it does](#what-it-does)
- [Architecture](#architecture)
- [Attack scenarios & MITRE ATT&CK](#attack-scenarios--mitre-attck)
- [Measured response speed (MTTR)](#measured-response-speed-mttr)
- [Quick start](#quick-start)
- [Safety by construction](#safety-by-construction)
- [Kestrel vs Falco Talon](#kestrel-vs-falco-talon)
- [Repository layout](#repository-layout)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [License & disclaimer](#license--disclaimer)

## What it does

Kestrel is the only custom service in the lab; everything around it is an upstream component from a
pinned Helm chart. When a tracked technique runs in a workload:

1. **Falco** detects it from syscalls (`modern_ebpf`) and emits an alert.
2. **Falcosidekick** forwards the alert to the responder's webhook with a shared-secret header, and
   in parallel to Loki, the Falcosidekick UI and a raw Discord channel.
3. The **responder** authenticates the webhook, checks size and schema, and **deduplicates** one
   incident per `(rule, namespace, pod)` within a window.
4. A worker matches the incident against the **declarative policy**, applies target and
   **protected-namespace** checks and a **rate limit**, then runs the policy's actions against the
   Kubernetes API in order: `label` → `isolate` (quarantine NetworkPolicy + detach from Service) →
   `collect_evidence` (pod spec, logs, events, Falco event — hashed) → `terminate` → `notify`
   (Discord summary with the incident ID, actions and evidence digest).
5. **Prometheus** scrapes the responder; **Grafana** shows events, actions and latency; a provisioned
   dashboard ships in the repo.

Every action writes a structured **audit** record with per-action latency on the responder's own
clock, which is what the MTTR benchmark measures.

## Architecture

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

Full detail lives in the project's architecture and responder-design docs.

## Attack scenarios & MITRE ATT&CK

Six scenarios model a container kill chain against the vulnerable app (command injection, CWE-78).
Each maps to a Falco rule and a policy rule; priorities are read from the installed Falco rules, not
invented. One command each.

| # | Scenario | MITRE ATT&CK | Falco rule (priority) | Response | Command |
|---|---|---|---|---|---|
| 1 | Interactive shell in container | T1609 | Terminal shell in container (Notice) | label, notify | `make attack-1` |
| 2 | Read `/etc/shadow` via injection | T1003.008 | Read sensitive file untrusted (Warning) | label, isolate, evidence, notify | `make attack-2` |
| 3 | Reverse shell to attacker | T1059 | Redirect STDOUT/STDIN to Network Connection (Notice) | label, isolate, evidence, terminate, notify | `make attack-3` |
| 4 | Drop & execute a new binary | T1105 | Drop and execute new binary in container (Critical) | label, isolate, evidence, terminate, notify | `make attack-4` |
| 5 | Kubernetes API recon with SA token | T1613, T1552.007 | Contact K8S API Server From Container (Notice) | label, isolate, evidence, notify | `make attack-5` |
| 6 | Outbound to "mining pool" port | T1496 | Kestrel Outbound Connection to Mining Pool Port (Critical, custom) | label, isolate, evidence, terminate, notify | `make attack-6` |

Scenario 1 only flags and notifies (an interactive shell may be a real admin); the graduated policy
escalates to isolate/terminate for unambiguous compromise. Each scenario is documented in detail in
the project's attack-scenarios doc.

## Measured response speed (MTTR)

**[REAL DATA] 2026-12-05.** 120 incidents, 20 per scenario, 100% detection, live policy
(`dryRun: false`). Lab: WSL2 on Windows 11, k3s `v1.37.2+k3s1`, containerd `2.3.7`, 4 vCPU / 6 GB.
Seconds; percentiles are nearest-rank on raw per-incident values (not histogram buckets). `n/a` = the
scenario's policy has no such action.

| Scenario | Pipeline p50 / p95 | Containment (isolate) p50 / p95 | Termination (terminate) p50 / p95 |
|---|---|---|---|
| Terminal shell | 0.006 / 0.007 | n/a | n/a |
| Read sensitive file | 0.004 / 0.005 | 0.033 / 0.038 | n/a |
| Reverse shell | 0.006 / 0.008 | 0.037 / 0.135 | 0.095 / 0.178 |
| Container drift | 0.004 / 0.006 | 0.033 / 0.134 | 0.109 / 0.187 |
| K8S API recon | 0.004 / 0.005 | 0.034 / 0.042 | n/a |
| Mining-pool outbound | 0.004 / 0.005 | 0.029 / 0.125 | 0.097 / 0.187 |

Both G5 targets are met with a large margin: **p95 time to containment ≤ 0.135 s** (target < 5 s) and
**p95 pipeline latency ≤ 0.008 s** (target < 1 s). The full end-to-end response p95 reaches ~2.8 s
only because the `notify` Discord round-trip dominates that tail; the in-cluster enforcement actions
complete in tens to low-hundreds of milliseconds, which is why the responder enforces before it
notifies. Harness and method: [benchmark/](benchmark/) (and the project's testing/CI doc). Analysis:
[notebooks/mttr-benchmark.ipynb](notebooks/mttr-benchmark.ipynb).

## Quick start

The lab installs from official docs (no bundled install script); pinned versions live in
[infra/versions.env](infra/versions.env). Five steps — full detail is in the project's lab-setup doc:

1. **Lab host & cluster.** WSL2 (6 GB / 4 vCPU) and k3s with the pinned version, Traefik disabled
   (lab-setup §1–2).
2. **Secrets.** Create the Falco↔responder shared webhook token and the Discord webhook secret —
   read interactively, never committed (lab-setup §3.1).
3. **Install the stack.** Falco + Falcosidekick, kube-prometheus-stack, Loki + Alloy, and the Grafana
   dashboard, each from its pinned chart / values in [infra/](infra/) (lab-setup §3–8).
4. **Deploy the responder.** `helm upgrade --install kestrel deploy/kestrel -n kestrel --set
   'targetNamespaces={vuln-app}'` (the chart creates the `kestrel` namespace) plus the webhook-token
   secret — see [deploy/kestrel/README.md](deploy/kestrel/README.md). It ships `dryRun: true`; flip it
   per the rollout procedure.
5. **Run a scenario and watch.** From the repo root (Git Bash):

   ```bash
   make attack-3     # reverse shell: isolate → evidence → terminate → notify
   ```

   Watch the "Kestrel Responder" dashboard in Grafana and the Discord summary. `make attack-all` runs
   all six; `make help` lists the targets.

No cluster yet? The end-to-end suite runs against an ephemeral kind cluster with `make e2e` (needs
kind, helm, docker, uv).

## Safety by construction

- **Ordered response.** Evidence is captured before anything destructive; containment precedes
  termination. A pod is only deleted after its UID is re-verified (no racing a rescheduled pod).
- **Protected namespaces.** `kube-system`, `falco`, `kestrel` and `monitoring` are never modified,
  even if the policy says otherwise.
- **Dry-run.** The shipped policy changes nothing and records "would do X", so a policy can be tuned
  before it acts. Dry-run can be forced on globally; it can never be forced off.
- **Dedup & rate limit.** One incident per `(rule, namespace, pod)` per window, and a token-bucket
  rate limit, so an alert flood produces a bounded number of actions.
- **Least privilege.** Scoped RBAC; the webhook is authenticated with a shared secret; no secrets or
  webhook URLs live in the repo.
- **Auditable & idempotent.** Every action emits a structured audit record; re-running an action
  converges rather than duplicating.

The threat model, operations runbook and policy schema are documented with the project.

## Kestrel vs Falco Talon

Falco already has an official-ecosystem response engine, **[Falco Talon](https://falco-talon.github.io/docs/)**.
Kestrel is not trying to replace it — it reimplements a narrow slice on purpose, to show the
engineering Talon abstracts away. The table below reflects the current Talon docs (read 2026-12-05).

| Dimension | Falco Talon | Kestrel |
|---|---|---|
| What it is | Declarative response engine (Go), maintained in the Falco ecosystem | One responder service (Python / FastAPI), this repo |
| Breadth of actions | **17 actionners** — terminate, label, annotation, networkpolicy, exec, script, log, download, tcpdump, sysdig, delete, node cordon/drain, plus Calico/Cilium policies and `aws:lambda` / `gcp:function` | **5 actions** — label, isolate, collect_evidence, terminate, notify |
| Evidence outputs | local file, `aws:s3`, `gcp:gcs`, `minio:s3` | local PVC bundle with a **SHA-256 manifest** (verifiable chain of custody) |
| Notifiers | k8sevents, Slack, Loki, Elasticsearch, SMTP, webhook | Discord summary (the `notify` action) |
| Action ordering | actions run sequentially within a rule (rules top-to-bottom); **no explicit evidence-before-terminate guarantee** (docs show it only as an example) | **enforced order**: evidence before any destructive action, contain before terminate |
| Dry-run | rule-level `dry_run` (default `false`) | sticky, multi-layer: policy default + per-rule + a global force-on that **can never be forced off** |
| Safety extras | rule/action `continue`, `ignore_errors` | protected namespaces, dedup, token-bucket rate limit, **UID-pinned deletes**, least-privilege RBAC |
| Maturity | GA since v0.1.0 (Sep 2024), actively maintained | lab / portfolio project, single-node |

Talon is broader, has more outputs and notifiers, and is maintained — for a real cluster it is the
pragmatic choice, and you should **evaluate Talon first**. Kestrel earns its keep as a portfolio piece
by making the hard parts explicit and testable: a guaranteed evidence-before-terminate order,
idempotent UID-pinned writes, a hashed evidence chain, a sticky multi-layer dry-run, and its own
threat model and tests. The decision is recorded in ADR-0001 (custom responder vs Falco Talon).

Sources (Falco Talon docs, read 2026-12-05): [actionners](https://falco-talon.github.io/docs/actionners/list/),
[outputs](https://falco-talon.github.io/docs/outputs/), [notifiers](https://falco-talon.github.io/docs/notifiers/),
[rules](https://falco-talon.github.io/docs/rules/).

## Repository layout

| Path | What |
|---|---|
| `responder/` | The Kestrel responder (Python, FastAPI) — the only custom service. |
| `deploy/kestrel/` | Helm chart for the responder, with the default `ResponsePolicy`. |
| `apps/vulnerable-app/` | Intentionally vulnerable target app (lab only). |
| `attacks/` | Attack scripts, one per scenario, plus `attack-all`. |
| `infra/` | Pinned Helm values for k3s, Falco, Prometheus, Loki/Alloy, Grafana; kind e2e config; `infra/lab/` live benchmark policy. |
| `benchmark/` | MTTR benchmark harness and parser. |
| `notebooks/` | MTTR analysis notebook. |

## Limitations

- **Single-node WSL2 lab**, not production. All timestamps come from one node clock; multi-node use
  would need NTP alignment before the latency numbers mean anything (ADR-0007).
- **Isolation does not kill an established TCP session.** kube-router accepts `ESTABLISHED,RELATED`
  traffic, so an already-open reverse shell survives `isolate`; only new connections are blocked.
  This is why high-confidence policies end with `terminate` (measured, S3-08).
- **`notify` depends on an external service.** The Discord round-trip dominates the full-response
  tail, so containment/termination are reported separately.
- **The vulnerable app is deliberately insecure** (command injection, runs as root, writable rootfs,
  mounted SA token) and must only run inside the lab.
- `node-exporter` is disabled on WSL2 (no host `/proc/sys` access); responder metrics do not depend
  on it. Open items are tracked in the project's risks-and-open-questions doc.

## Roadmap

- Production-shaped hardening: multi-node, NTP-aligned clocks, HA responder.
- More response actions (e.g. cordon/drain, snapshot volumes) and richer evidence.
- Pluggable notifiers beyond Discord; a notify path that does not sit on the response critical path.

## License & disclaimer

License: to be added (see S6-07). Until then, all rights reserved by the author.

Kestrel and its vulnerable app and attack scripts are for **authorized, local lab use only**. The
attack tooling targets only the in-cluster lab app and references no host or system outside the
cluster. Do not point any of it at systems you do not own or are not authorized to test.
