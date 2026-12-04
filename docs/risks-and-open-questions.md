# Risks, Items to Verify, Open Decisions

Version 0.1. Review this list at the start of each work session. Close items by linking the evidence (command output, doc URL, commit).

## 1. Risk register

Likelihood and impact: L (low), M (medium), H (high).

| ID | Risk | L | I | Mitigation / next step | Status |
|---|---|---|---|---|---|
| R-01 | Established reverse shell survives isolation on kube-router (conntrack accepts ESTABLISHED before policy chains). | H | M | TC-ISO-02 measures it. Policy for scenario 3 includes `terminate`. Document result. | **Confirmed/mitigated (S3-08, 2026-11-22): established connections DO survive isolation on k3s v1.37.2 (TC-ISO-02); new connections are blocked both ways. Mitigation stands — scenarios 3, 4, 6 end with `terminate`. Documented in attack-scenarios.md and deploy/kestrel/README.md.** |
| R-02 | "Contact K8S API Server From Container" does not fire on k3s. | M | H | **Closed 2026-11-21: scenario 5 fires on k3s (priority Notice, k8s fields present).** | Closed |
| R-03 | Some stable rules lack `k8s.ns.name` / `k8s.pod.name` in output, so the responder ignores them. | L | H | Falco 0.45 chart default `append_output: [suggested_output: true]` appends container/k8s fields to every rule (seen in spike 0001). Verified 2026-11-21: all five triggered rules (scenarios 1-5) carry `k8s.ns.name`, `k8s.pod.name`, `container.id` in `output_fields`; `time` has nanosecond precision. | Closed |
| R-04 | "Read sensitive file untrusted" has exceptions that cover the app process tree. | L | M | **Closed 2026-11-21: scenario 2 fires (priority Warning).** | Closed |
| R-05 | `/tmp` mounted as `emptyDir` or read-only root FS on the target hides drift detection. | M | H | Vulnerable-app spec forbids it (attack-scenarios section 1). | Mitigated by design |
| R-06 | Port 4444 overlap between reverse shell (common default) and mining ports. | H | L | Reverse shell uses 9001. | Mitigated by design |
| R-07 | Quarantine label set by `label` would isolate pods meant only to be flagged. | H | H | Separate `kestrel.io/flagged` and `kestrel.io/quarantine` labels. | Mitigated by design |
| R-08 | 8 GB VM runs out of memory with Prometheus stack + Falco + Loki. | M | M | Budget in architecture section 7; short retention; measure after first install. **[REAL DATA] S5-04 (2026-12-04): full stack idle uses 3342 Mi of the 6 GB cap (56%, ~2.6 GB headroom); 6 GB is enough at idle. Prometheus + Grafana (~1 GB) dominate — cut first if the S5-05 benchmark runs tight.** | Mitigated (idle); revisit under benchmark load (S5-05) |
| R-09 | kind's default CNI does not enforce NetworkPolicy in the pinned version, making isolation e2e meaningless. | M | M | `VERIFY`; fall back to Calico in kind. | Open |
| R-10 | Distroless Python base ships an older Python than the 3.12 floor. | M | M | ADR-0006 decision. | Open |
| R-11 | Responder egress to the API server blocked or allowed unexpectedly because policy is evaluated after DNAT. | M | M | Test in lab with responder NetworkPolicy on and off. | **Closed (S3-07, 2026-11-22): kube-router evaluates egress _after_ DNAT; a TCP 443 rule did not reach the API server, so the policy now allows TCP 6443 (`networkPolicy.apiServer`). Verified reachable with NP on, TCP 80 still blocked. See architecture section 9.** |
| R-12 | Falco rule names or priorities change between 0.45.x patch releases. | L | M | Policy matches on names; scenario tests fail loudly; pin chart version. | Mitigated by design |
| R-13 | Discord rate limits during `make attack-all`. | M | L | Retry once, aggregate rate-limited notices. | Mitigated by design |
| R-14 | Time sink: polishing observability before the responder works. | M | M | Order of work is the owner's call; flagged here as a scope risk. | Open |
| R-15 | Host has 32.8 GB free on C: (only drive). The WSL2 virtual disk grows with container images and Prometheus/Loki data, and does not shrink by itself. | M | H | Short retention; prune unused images (`k3s crictl rmi --prune`); keep at least 15 GB free on C:. Lower than with a VM (ADR-0007). | Open |
| R-16 | Host has 15.7 GB RAM. | L | M | WSL2 capped at 6 GB in `.wslconfig` (raise to 8 GB only for benchmarks); idle lab measured at 970 Mi. Trim observability first if Windows swaps. | Mitigated by ADR-0007 |
| R-17 | WSL2 NAT address may change after a Windows reboot, and the k3s node IP with it. The Windows kubeconfig points at that IP (localhost forwarding does not work with interop disabled), so it must be updated too. | M | M | Survived `wsl --shutdown` in spike 0001. Retest after a Windows reboot. Recovery: `sudo systemctl restart k3s`; worst case uninstall and reinstall the pinned version. | Open |
| R-18 | Installing the distro's `iptables` package changes which binaries k3s uses. | L | M | Do not install it; use k3s bundled tools for inspection. | Mitigated by design |
| R-19 | WSL2 interop and `C:` automount let a process that escapes a container reach Windows. | L | H | Disable interop and automount in `/etc/wsl.conf` before the first attack scenario (Sprint 1); choose the daily kubectl workflow at the same time. | Open |
| R-20 | The WSL distro stops when no session is open, taking k3s down (and Falco with it) mid-work or mid-benchmark. | H | M | Keep a WSL terminal open while the lab is in use; benchmark runs check node `Ready` before starting. | Mitigated by procedure |

## 2. Items to verify (VERIFY)

Each must be checked against the pinned version with the stated method before the related code or values are written.

| # | Claim to verify | Method | Used in |
|---|---|---|---|
| V-01 | Falcosidekick webhook keys in the Falco chart: address, custom headers, minimum priority, mutual TLS. **Closed (S1-01):** `falcosidekick.config.webhook.{address,method,customHeaders,minimumpriority,mutualtls,checkcert}` in subchart 0.14.3; secrets via `config.existingSecret` (env `WEBHOOK_*`). **Confirmed (S2-10):** `helm template` shows `existingSecret` listed after the chart's generated secret in `envFrom`, so `WEBHOOK_CUSTOMHEADERS` from `falcosidekick-outputs` overrides the chart's empty value; webhook wired to the responder. | `helm show values falcosecurity/falco --version <pin>` and Falcosidekick docs | architecture, responder-design |
| V-02 | Falcosidekick Loki and Discord output keys. **Discord closed (S1-01):** `config.discord.{webhookurl,icon,minimumpriority}`, env `DISCORD_WEBHOOKURL`. **Loki closed (S5-02):** `config.loki.{hostport,endpoint,minimumpriority}`, endpoint default `/loki/api/v1/push`, a non-empty `hostport` enables the output. | Same | architecture |
| V-03 | Falcosidekick UI dependency on Redis and its memory. **Closed (S1-01):** `webui.redis.enabled: true` by default with a 1Gi PVC; limits set in `infra/falco/values.yaml`; real usage measured after install. | Chart values | architecture section 7 |
| V-04 | Falco `append_output` (or equivalent) key and chart exposure. **Closed (S1-01):** `falco.append_output`, default `- suggested_output: true`. | Falco config reference, `helm show values` | attack-scenarios section 3 |
| V-05 | Container name and rules file path inside the Falco pod. Container name `falco` confirmed (`logs -c falco` works, spike 0001); rules path still open. | `kubectl -n falco get ds falco -o yaml` | attack-scenarios section 2 |
| V-06 | `fd.sport` is the server port on outbound connect. **Closed 2026-11-21: confirmed via upstream minerpool macros and rule validation. The `outbound` macro is deliberately NOT used (it excludes RFC 1918).** | custom rule |
| V-07 | Falco rule file validation command for 0.45.x. **Closed 2026-11-21: `falco --validate <base> --validate <file>` via the `falcosecurity/falco:0.45.2` image. Wired into the CI `manifests` job 2026-12-01 (S4-05), image pinned by digest.** | CI `manifests` job |
| V-08 | k3s default pod/service CIDRs. **Closed 2026-11-21:** cluster `10.42.0.0/16` (node slice `10.42.0.0/24`), service `10.43.0.0/16`, API service IP `10.43.0.1`; matches docs.k3s.io/cli/server defaults. | `k3s` docs for the pinned version | NetworkPolicies |
| V-09 | kindnet NetworkPolicy enforcement in the pinned kind version. **Closed 2026-12-01 (S4-03): resolved at test time instead of by assumption — the isolate e2e test probes client→pod reachability after isolation and skips the traffic assertion when the CNI does not enforce policy, keeping the object-level assertions. Traffic isolation is proven in the lab (TC-ISO/S3-08).** | kind release notes / e2e probe | e2e |
| V-10 | Core Event field selectors (`reportingComponent`, `reason`, `involvedObject.uid`). | `kubectl get events --field-selector ...` on the cluster | evidence, runbook |
| V-11 | `read_namespaced_pod_log` supports `limit_bytes` and `previous`; error code when no previous container. | `kubernetes` client docs / live test | evidence |
| V-12 | Latest stable CPython and wheel availability of pydantic-core and other compiled deps. **Closed 2026-11-21:** latest stable 3.15.2; distroless `python3-debian13` ships Debian 13 Python 3.13.5; `uv sync` on 3.13 resolves all wheels. | python.org, PyPI | responder |
| V-13 | `pip-audit` invocation against a `uv` lockfile. **Closed 2026-12-01 (S4-01): `uv export --frozen --no-dev --no-emit-project --format requirements-txt` to a file, then `pip-audit --requirement <file> --disable-pip` (reads the pinned, hashed export without pip resolution).** | pip-audit and uv docs | CI |
| V-14 | Responder egress path to API server under kube-router. **Closed 2026-11-22 (S3-07, `v1.37.2+k3s1`): kube-router evaluates egress _after_ Service DNAT, so TCP 443 does not reach the API server; the responder egress now allows TCP 6443 (`networkPolicy.apiServer`). Probe pod verified: API server reachable with NP on, TCP 80 still blocked, DNS unaffected.** | Lab test | responder NetworkPolicy |

## 3. Decisions from the project owner (DECISION)

### Decision log

| Date | Items | Outcome |
|---|---|---|
| 2026-11-21 | D-01 | VMware Workstation, Ubuntu 24.04 server VM, 4 vCPU / 8 GB. |
| 2026-11-21 | D-02 | GitHub user `hamasfaa`, repo `github.com/hamasfaa/kestrel`, image `ghcr.io/hamasfaa/kestrel-responder`. |
| 2026-11-21 | D-03 to D-11 | Recommendations below accepted as written. ADR-0002, ADR-0004 and ADR-0005 moved to Accepted. |
| 2026-11-21 | D-12 | ADR-0006 accepted: distroless Debian 13 (`nonroot`), Python 3.13. Latest stable (3.15) traded for a minimal base. |
| 2026-11-21 | D-13 | Lab host changed from a VMware VM to the existing WSL2 Ubuntu distro after spike 0001 passed ([ADR-0007](adr/0007-wsl2-as-lab-host.md)). Supersedes the hypervisor part of D-01. Pins: k3s `v1.37.2+k3s1`, Falco chart `9.2.2` (app `0.45.2`), in `infra/versions.env`. |

### Original options

| # | Question | Options | Recommendation |
|---|---|---|---|
| D-01 | Host OS and hypervisor for the lab VM (brief placeholder). | Host checked on 2026-11-21: Windows 11 Home (no Hyper-V Manager on Home edition), i5-12500H 12C/16T, 15.7 GB RAM, Windows hypervisor already active (VBS/WSL platform), VirtualBox 7.1.6 and VMware Workstation installed. Options: VMware Workstation or VirtualBox. WSL2 not recommended (Falco needs a full VM kernel with BTF; WSL kernel differs). | VMware Workstation or VirtualBox, Ubuntu 24.04 server, 4 vCPU / 8 GB. Both run on top of the active Windows hypervisor, so performance is lower than native VT-x; measure in Sprint 0. |
| D-02 | GitHub username for repo, GHCR path and Cosign identity. | | Needed before writing CI. |
| D-03 | Prometheus packaging. | kube-prometheus-stack (Alertmanager off) vs standalone Prometheus + Grafana. | kube-prometheus-stack, measure memory, fall back if over budget. |
| D-04 | Responder deployment packaging. | Helm chart vs Kustomize. | Helm chart (RoleBinding per target namespace from a list). |
| D-05 | Ship responder audit logs to Loki? | Yes via Grafana Alloy (extra memory), or no (Loki holds Falco alerts only). | **Resolved 2026-12-03: Yes.** Grafana Alloy (DaemonSet) ships the responder stdout to Loki (`infra/alloy/values.yaml`); Falcosidekick writes Falco alerts to the same Loki. Alerts and responses share one Grafana timeline (S5-02). |
| D-06 | Install `netcat-traditional` in the vulnerable app? | Yes (Netcat RCE rule also exercised) / No. | Yes, documented as a deliberate weakness. |
| D-07 | Discord: one channel for raw alerts and summaries, or two? | One / two webhooks. | Two channels: raw alerts are noisy, summaries are what an analyst acts on. |
| D-08 | Approve RBAC additions beyond the brief: `events list`, `networkpolicies list`. | Approve / drop features. | Approve: required for related-events evidence and residual-policy detection. |
| D-09 | Approve label scheme deviation: `kestrel.io/flagged` for `label`, `kestrel.io/quarantine` only for `isolate`. | Approve / keep brief's example. | Approve (risk R-07). |
| D-10 | Approve isolate-before-evidence order (ADR-0002). | Brief's order / proposed order. | Proposed order; evidence still precedes `terminate`. |
| D-11 | Evidence from inside the container (e.g. hash of `/tmp/payload`) needs `pods/exec`. | Grant exec (larger blast radius) / API-only evidence in v1. | API-only in v1; revisit with the ephemeral-container stretch goal. |
| D-12 | Base image (ADR-0006). | Distroless Python vs Debian slim vs Chainguard/Wolfi. | See ADR-0006. |
