# Lab Setup

Version 0.1. How the Kestrel lab is brought up on the WSL2 lab host ([ADR-0007](adr/0007-wsl2-as-lab-host.md)). Tool installation itself follows the official docs linked below; this page records only the project-specific choices. Pinned versions live in [../infra/versions.env](../infra/versions.env).

## 1. Lab host (WSL2)

1. `%UserProfile%\.wslconfig`: `memory=6GB`, `processors=4`, `swap=4GB` ([WSL config](https://learn.microsoft.com/en-us/windows/wsl/wsl-config)).
2. `/etc/wsl.conf` in the distro: `[boot] systemd=true`, `[interop] enabled=false`, `appendWindowsPath=false`, `[automount] enabled=false`.
3. Keep one WSL terminal open while the lab is in use; the distro (and k3s) stops when no session is open (R-20).

## 2. k3s

1. Copy [../infra/k3s/config.yaml](../infra/k3s/config.yaml) to `/etc/rancher/k3s/config.yaml` (Traefik disabled).
2. Install the pinned `K3S_VERSION` with the official script and `INSTALL_K3S_VERSION` ([Quick-Start](https://docs.k3s.io/quick-start), [Environment Variables](https://docs.k3s.io/reference/env-variables)).
3. Copy `/etc/rancher/k3s/k3s.yaml` to `~/.kube/config` in WSL (mode 600) and to `%UserProfile%\.kube\config` on Windows.
4. On Windows, point the kubeconfig at the WSL IP, because localhost forwarding does not work with interop disabled:

   ```powershell
   wsl -d Ubuntu -- ip -4 addr show eth0          # note the inet address
   kubectl config set-cluster default --server=https://<wsl-ip>:6443
   kubectl get nodes
   ```

   Repeat step 4 whenever the WSL IP changes (R-17).

`kubectl` and `helm` run on Windows from the repo root ([kubectl on Windows](https://kubernetes.io/docs/tasks/tools/install-kubectl-windows/), [Installing Helm](https://helm.sh/docs/intro/install/)).

## 3. Falco and Falcosidekick

### 3.1 Secrets (once per cluster)

Two Secrets in namespace `falco`. Their values never go into the repo. The commands read values interactively so they do not land in shell history.

```powershell
kubectl create namespace falco --dry-run=client -o yaml | kubectl apply -f -

# Shared webhook token: Falcosidekick sends it to the responder, the responder checks it (S2-10).
# The SAME value must be in the responder's own Secret (see deploy/kestrel/README.md).
$tb = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($tb)
$token = [Convert]::ToHexString($tb).ToLower()
Write-Host "Responder webhook token: $token   (store it; reuse for kestrel-webhook-token)"

# Discord webhook for the RAW alert channel (Kestrel summaries use a different channel, D-07),
# plus the X-Kestrel-Token header Falcosidekick adds to the responder webhook (WEBHOOK_CUSTOMHEADERS,
# which overrides the chart's empty value because existingSecret is last in envFrom; V-01).
$sec = Read-Host "Discord webhook URL (raw alerts)" -AsSecureString
$url = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
kubectl -n falco create secret generic falcosidekick-outputs `
  --from-literal=DISCORD_WEBHOOKURL=$url `
  --from-literal=WEBHOOK_CUSTOMHEADERS="X-Kestrel-Token:$token"
Remove-Variable url, sec, tb

# Falcosidekick UI login (replaces the chart default admin:admin) with a random password
$bytes = New-Object byte[] 18
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$pw = [Convert]::ToBase64String($bytes)
kubectl -n falco create secret generic falcosidekick-ui-auth --from-literal=FALCOSIDEKICK_UI_USER="admin:$pw"
Write-Host "UI password: $pw   (store it in your password manager)"
Remove-Variable pw, bytes
```

Without a Discord URL yet, create `falcosidekick-outputs` with an empty value (`--from-literal=DISCORD_WEBHOOKURL=`); the Discord output then stays disabled.

### 3.2 Install or upgrade

```powershell
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo update falcosecurity
helm upgrade --install falco falcosecurity/falco -n falco --version 9.2.2 `
  -f infra/falco/values.yaml `
  --set-file "customRules.kestrel_rules\.yaml=infra/falco/rules/kestrel_rules.yaml"
kubectl -n falco rollout status ds/falco --timeout=5m
kubectl -n falco get pods
```

`--set-file` loads the custom mining-pool rule (`infra/falco/rules/kestrel_rules.yaml`, S1-08) into the chart's `customRules`, which mounts it into `/etc/falco/rules.d`. Validate the rule before upgrading:

```powershell
docker run --rm -v "${PWD}\infra\falco\rules:/r:ro" docker.io/falcosecurity/falco:0.45.2 `
  falco --validate /etc/falco/falco_rules.yaml --validate /r/kestrel_rules.yaml
```

### 3.3 Check

| Check | Command | Expected |
|---|---|---|
| Driver | `kubectl -n falco logs ds/falco -c falco \| Select-String "modern BPF"` | `Opening 'syscall' source with modern BPF probe.` |
| Alerts reach Falcosidekick | `kubectl -n falco logs deploy/falco-falcosidekick --tail=20` | Lines per alert, `Discord - POST OK` once a URL is set |
| UI | `kubectl -n falco port-forward svc/falco-falcosidekick-ui 2802:2802`, open `http://localhost:2802` | Login with `admin:admin` fails; the Secret's credentials work |

With Falcosidekick enabled, the chart switches Falco to `json_output: true`, so Falco's own log lines are JSON.

## 4. vulnerable-app (INTENTIONALLY VULNERABLE, LAB ONLY)

The image is built with Docker Desktop on Windows and imported straight into k3s's containerd. It is never pushed to a registry, and the Deployment uses `imagePullPolicy: Never`.

```powershell
# Docker Desktop must be running. From the repo root:
docker build -t kestrel/vulnerable-app:0.1.0 apps/vulnerable-app
docker save kestrel/vulnerable-app:0.1.0 -o "$env:TEMP\vulnerable-app.tar"

# Windows can write into the WSL filesystem even with automount disabled
Copy-Item "$env:TEMP\vulnerable-app.tar" "\\wsl$\Ubuntu\tmp\vulnerable-app.tar"
wsl -d Ubuntu -u root -- k3s ctr images import /tmp/vulnerable-app.tar
wsl -d Ubuntu -u root -- rm /tmp/vulnerable-app.tar
Remove-Item "$env:TEMP\vulnerable-app.tar"

kubectl apply -k apps/vulnerable-app/k8s
kubectl -n vuln-app rollout status deploy/vulnerable-app --timeout=2m
```

Check (benign request, no injection):

```powershell
kubectl -n vuln-app port-forward svc/vulnerable-app 8080:80
# second terminal:
curl.exe -s "http://localhost:8080/"
curl.exe -s "http://localhost:8080/api/diagnostics?host=127.0.0.1"
```

Expected: the "INTENTIONALLY VULNERABLE, LAB ONLY" banner, then normal ping output. Attacks are run from the `attacker` namespace, not from Windows ([attack-scenarios.md](attack-scenarios.md)).

After rebuilding the image with the same tag, re-import it and run `kubectl -n vuln-app rollout restart deploy/vulnerable-app`.

## 5. attacker (LAB ONLY)

Same build-and-import pattern as the target. The attacker pod only listens; nothing is exposed outside the cluster.

```powershell
docker build -t kestrel/attacker:0.1.0 apps/attacker
docker save kestrel/attacker:0.1.0 -o "$env:TEMP\attacker.tar"
Copy-Item "$env:TEMP\attacker.tar" "\\wsl$\Ubuntu\tmp\attacker.tar"
wsl -d Ubuntu -u root -- k3s ctr images import /tmp/attacker.tar
wsl -d Ubuntu -u root -- rm /tmp/attacker.tar
Remove-Item "$env:TEMP\attacker.tar"

kubectl apply -k apps/attacker/k8s
kubectl -n attacker rollout status deploy/attacker --timeout=2m
```

Check the listeners from inside the attacker pod:

```powershell
# iproute2 (ss) is not in the image; probe the ports with nc instead
kubectl -n attacker exec deploy/attacker -- bash -c "nc -zv -w1 127.0.0.1 9001; nc -zv -w1 127.0.0.1 3333; nc -zv -w1 127.0.0.1 4444"
kubectl -n attacker exec deploy/attacker -- curl -s -o /dev/null -w "payload %{http_code}\n" http://localhost:8000/payload
```

Expected: the three `nc` lines report `succeeded`, and the payload returns `200`. Reachability from the target (`attacker.attacker.svc`) is exercised in S1-05.

## 6. Prometheus (metrics, S5-01)

`kube-prometheus-stack` with Alertmanager disabled (D-03, option A), in the `monitoring` namespace. It
brings the Prometheus Operator (ServiceMonitor CRD), Prometheus, Grafana, kube-state-metrics and
node-exporter. The responder's NetworkPolicy already allows ingress from `monitoring`, and `/metrics`
is unauthenticated, so scraping needs only a ServiceMonitor.

```powershell
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts
helm repo update prometheus-community
helm upgrade --install kps prometheus-community/kube-prometheus-stack -n monitoring --create-namespace --version 94.3.0 `
  -f infra/prometheus/values.yaml
kubectl -n monitoring rollout status deploy/kps-kube-prometheus-stack-operator --timeout=5m

# Turn on the responder's ServiceMonitor (the CRD now exists):
helm upgrade kestrel deploy/kestrel -n kestrel --reuse-values --set serviceMonitor.enabled=true
```

### Check

| Check | Command | Expected |
|---|---|---|
| Operator up | `kubectl -n monitoring get pods` | `kps-...-operator`, `prometheus-kps-...`, `kps-grafana` Running |
| Responder target | `kubectl -n monitoring port-forward svc/kps-kube-prometheus-stack-prometheus 9090:9090`, open `http://localhost:9090/targets` | a `serviceMonitor/kestrel/kestrel-responder` target, state **UP** |
| Metrics present | in the Prometheus UI, query `kestrel_events_received_total` | a result once the responder has seen an event |

node-exporter is disabled in `infra/prometheus/values.yaml` (`nodeExporter.enabled: false`): on the
WSL2 node it cannot reach host `/proc`/`/sys` and its `:9100` target stays DOWN (verified 2026-12-03).
The responder metrics do not depend on it; re-enable it on a VM or bare-metal host if host-level
metrics are wanted.

The Loki datasource is provisioned from `infra/prometheus/values.yaml` (`grafana.additionalDataSources`),
so logs are queryable from the same Grafana once Loki is installed (section 7).

## 7. Loki and Alloy (logs, S5-02)

Logs go to Grafana Loki so Falco alerts and the responder's actions sit on one timeline (D-05).
`grafana/loki` runs in SingleBinary mode with filesystem storage (no object store, no HA); `grafana/alloy`
is a DaemonSet that ships the responder's stdout. Both install into the `monitoring` namespace and push
to `http://loki.monitoring.svc.cluster.local:3100`. Falcosidekick writes Falco alerts to the same Loki
(its output is already configured in `infra/falco/values.yaml`).

```powershell
helm repo add grafana https://grafana.github.io/helm-charts
helm repo update grafana

# Loki (single binary, filesystem). Pinned LOKI_CHART_VERSION.
helm upgrade --install loki grafana/loki -n monitoring --version 7.7.0 `
  -f infra/loki/values.yaml
kubectl -n monitoring rollout status statefulset/loki --timeout=5m

# Alloy (DaemonSet) ships the responder logs. Pinned ALLOY_CHART_VERSION.
helm upgrade --install alloy grafana/alloy -n monitoring --version 1.16.0 `
  -f infra/alloy/values.yaml
kubectl -n monitoring rollout status daemonset/alloy --timeout=5m

# Re-apply Falco so Falcosidekick picks up the new Loki output (section 3.2 upgrade with the Loki key).
helm upgrade falco falcosecurity/falco -n falco --version 9.2.2 `
  -f infra/falco/values.yaml `
  --set-file "customRules.kestrel_rules\.yaml=infra/falco/rules/kestrel_rules.yaml"

# Re-apply kube-prometheus-stack so Grafana provisions the Loki datasource (added to its values in
# S5-02). Grafana loads datasources at startup, so restart it after the upgrade.
helm upgrade kps prometheus-community/kube-prometheus-stack -n monitoring --version 94.3.0 `
  -f infra/prometheus/values.yaml
kubectl -n monitoring rollout restart deploy/kps-grafana
kubectl -n monitoring rollout status deploy/kps-grafana --timeout=5m
```

### Check

| Check | Command | Expected |
|---|---|---|
| Loki ready | `kubectl -n monitoring get pods -l app.kubernetes.io/name=loki` | `loki-0` Running 2/2 (loki + config-reloader sidecar) |
| Alloy ready | `kubectl -n monitoring get pods -l app.kubernetes.io/name=alloy` | one `alloy-...` per node, Running 2/2 |
| Responder logs in Loki | Grafana → Explore → Loki, query `{job="kestrel/responder"}` | the responder's JSON log lines |
| Falco alerts in Loki | Grafana → Explore → Loki, query `{source="syscall"}` after an attack | Falco alert entries (Falcosidekick labels alerts by event source, rule, priority) |

If Loki `loki-0` stays `Pending`, check the `local-path` PVC bound (`kubectl -n monitoring get pvc`).
Memory is the main risk on WSL2 (R-08): Loki is capped at 512Mi and Alloy at 128Mi; if the node is
tight, stop the Falcosidekick UI/Redis or drop node-exporter rather than Loki.

## 8. Grafana dashboards (S5-03)

Dashboards live as JSON in [../infra/grafana/dashboards/](../infra/grafana/dashboards/) and are
provisioned automatically. `kubectl apply -k infra/grafana` renders a ConfigMap labelled
`grafana_dashboard`, which the kube-prometheus-stack Grafana sidecar imports (it watches every
namespace for that label; `grafana.sidecar.dashboards` in `infra/prometheus/values.yaml`). The
dashboard uses datasource template variables (`DS_PROMETHEUS`, `DS_LOKI`) so it binds to whatever
Prometheus and Loki datasources Grafana has — no hard-coded UIDs.

```powershell
kubectl apply -k infra/grafana
```

### Check

| Check | Command | Expected |
|---|---|---|
| ConfigMap present | `kubectl -n monitoring get cm kestrel-dashboards --show-labels` | label `grafana_dashboard=1` |
| Sidecar imported it | `kubectl -n monitoring logs deploy/kps-grafana -c grafana-sc-dashboard --tail=20` | a line adding `kestrel-responder.json` |
| Dashboard visible | Grafana → Dashboards | "Kestrel Responder" (events by rule, actions by result, latency p50/p95, queue depth, dry-run, logs) |

Re-run `kubectl apply -k infra/grafana` after editing a dashboard JSON; the sidecar reloads it within
about a minute (no Grafana restart needed).
