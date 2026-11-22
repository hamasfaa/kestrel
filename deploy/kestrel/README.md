# Kestrel responder Helm chart

Deploys the responder into the k3s lab with least-privilege RBAC per target namespace, a responder
NetworkPolicy, an evidence PVC and a ConfigMap-driven policy. This chart replaces the temporary
`infra/responder/` manifests (S2-09).

## What it renders

| Object | Notes |
|---|---|
| Namespace `kestrel` | Labeled `kestrel.io/protected: "true"`; set `namespace.create=false` to manage it yourself. |
| ServiceAccount `kestrel-responder` | `automountServiceAccountToken: true` (the only lab workload that mounts its token). |
| Role + RoleBinding | One pair **per `targetNamespaces` entry**. Verbs: `pods` get/list/patch/delete, `pods/log` get, `events` create/list, `networkpolicies` get/list/create (architecture section 6, D-08). None in the `kestrel` namespace. |
| ConfigMap `kestrel-responder-policy` | Carries `policy.yaml`; the Deployment checksums it so `helm upgrade` rolls the pod. |
| PersistentVolumeClaim `kestrel-responder-evidence` | `ReadWriteOnce`, `local-path`. |
| NetworkPolicy `kestrel-responder` | Ingress only from `networkPolicy.ingressNamespaces` (falco, monitoring) on the HTTP port; egress DNS + TCP 443 (kube-apiserver via its Service, and Discord — no FQDN support). |
| Deployment + Service | Hardened pod (non-root, read-only root fs, all caps dropped, `RuntimeDefault` seccomp, `fsGroup` for the PVC), single replica. |

Secrets are **never** in the chart or git: they are created out of band (below) and mounted as files
under `/var/run/secrets/kestrel`.

## 1. Build and import the image (Workflow A)

The image uses a distroless base and a Debian-13 builder (ADR-0006), bases pinned by digest.

```bash
# On the Docker host (Windows / Docker Desktop):
docker build -t kestrel-responder:dev responder/
docker save kestrel-responder:dev -o kestrel-responder-dev.tar

# Inside the WSL k3s node:
sudo k3s ctr images import kestrel-responder-dev.tar
sudo k3s ctr images ls | grep kestrel-responder   # confirm it is present
```

The Deployment uses `imagePullPolicy: Never` (k3s containerd, not a registry). To pin by digest, set
`image.digest` and reference the imported digest.

## 2. Create the Secrets (not committed)

```bash
kubectl create namespace kestrel --dry-run=client -o yaml | kubectl apply -f -

# Shared Falcosidekick webhook token (same value Falcosidekick sends in X-Kestrel-Token, S2-10):
TOKEN="$(openssl rand -hex 32)"
kubectl -n kestrel create secret generic kestrel-webhook-token \
  --from-literal=webhook-token="$TOKEN"

# Optional: Discord webhook for Kestrel summaries. Omit to leave notify skipped.
kubectl -n kestrel create secret generic kestrel-discord \
  --from-literal=discord-url="https://discord.com/api/webhooks/..."
```

The key names (`webhook-token`, `discord-url`) match the file paths the responder reads. The
`kestrel-discord` source is `optional` in the pod, so the responder starts without it.

## 3. Install or upgrade

```bash
helm upgrade --install kestrel deploy/kestrel -n kestrel \
  --set 'targetNamespaces={vuln-app}'

kubectl -n kestrel rollout status deploy/kestrel-responder
```

`targetNamespaces` must match the namespaces the policy acts in, or actions get `403` at apply time.
The shipped policy runs in dry-run; flip rules following `docs/policy-reference.md` section 7. Re-run
the same command after rebuilding the image (delete the pod to pick up a `:dev` rebuild:
`kubectl -n kestrel rollout restart deploy/kestrel-responder`).

## 4. Smoke test

```bash
kubectl -n kestrel port-forward deploy/kestrel-responder 8080:8080 &
curl -s localhost:8080/healthz          # {"status":"ok"}
curl -s localhost:8080/readyz           # {"status":"ready"}
curl -s localhost:8080/metrics | head   # Prometheus exposition

# Authenticated webhook (replace $TOKEN):
curl -s -XPOST localhost:8080/v1/events/falco \
  -H "X-Kestrel-Token: $TOKEN" -H 'content-type: application/json' \
  -d '{"rule":"x","priority":"Warning","output":"o","time":"2026-11-21T00:00:00Z",
       "source":"syscall","output_fields":{"k8s.ns.name":"vuln-app","k8s.pod.name":"p"}}'
```

## Limitations

- Single replica: dedup, rate limiting and per-pod locks are in memory and the evidence volume is
  `ReadWriteOnce` (architecture section 8).
- NetworkPolicy cannot pin Discord by hostname (no FQDN support), so egress is `TCP 443` to any
  address. Documented, not a bug.
- **Isolation does not kill established connections.** On k3s/kube-router, conntrack accepts
  `ESTABLISHED,RELATED` traffic before the policy chains, so `isolate` blocks only *new*
  connections (verified both directions, TC-ISO-01/02, S3-08). An attacker's existing reverse
  shell keeps working after `isolate`. This is why high-confidence policies (scenarios 3, 4, 6)
  end with `terminate`.
- NetworkPolicy is additive: a pre-existing allow policy that still selects the quarantined pod
  re-opens that traffic (TC-ISO-03). The responder detects this and reports `partial` with
  `KestrelIsolationPartial` (ADR-0005).
