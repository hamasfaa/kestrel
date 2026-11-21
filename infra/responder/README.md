# Responder lab deployment (temporary)

These plain manifests run the responder in the k3s lab so the end-to-end path
(Falcosidekick → webhook → queue → workers) can be exercised while the responder
is still in **dry-run, log-only** mode. They are deliberately minimal:

- No RBAC is bound. The current handler only logs incidents; it makes no
  Kubernetes API calls. RBAC arrives with the real actions.
- The container is hardened per NFR-SEC-02: non-root, read-only root filesystem,
  all capabilities dropped, `RuntimeDefault` seccomp, resource limits, and
  liveness/readiness probes.

The Helm chart in `deploy/kestrel` (S3-06) replaces all of this with
least-privilege RBAC per target namespace, a responder NetworkPolicy, an
evidence PVC, and a ConfigMap-driven policy. **Do not build on these files.**

## Build the image

The image uses a distroless base and a Debian-13 builder (ADR-0006), bases
pinned by digest. Build it with Docker:

```bash
docker build -t kestrel-responder:dev responder/
```

## Import the image into k3s

k3s uses its own containerd, so a Docker-built image must be imported; it is not
pulled from a registry (the Deployment sets `imagePullPolicy: Never`). Save the
image on the Docker host, then import it inside the WSL node (Workflow A):

```bash
# On the Docker host (Windows / Docker Desktop):
docker save kestrel-responder:dev -o kestrel-responder-dev.tar

# Inside the WSL k3s node:
sudo k3s ctr images import kestrel-responder-dev.tar
sudo k3s ctr images ls | grep kestrel-responder   # confirm it is present
```

Re-import after each rebuild (the tag stays `:dev`, so delete the old pod to pick
up the new image: `kubectl -n kestrel rollout restart deploy/kestrel-responder`).

## Create the webhook token Secret

The responder reads the shared Falcosidekick secret from a file, not an env var.
Generate a token once and create the Secret (do not commit it):

```bash
kubectl create namespace kestrel --dry-run=client -o yaml | kubectl apply -f -

TOKEN="$(openssl rand -hex 32)"
kubectl -n kestrel create secret generic kestrel-webhook-token \
  --from-literal=webhook-token="$TOKEN"
```

Keep `$TOKEN`: S2-10 configures Falcosidekick to send it in the `X-Kestrel-Token`
header.

## Apply

```bash
kubectl apply -f infra/responder/namespace.yaml
kubectl apply -f infra/responder/deployment.yaml
kubectl apply -f infra/responder/service.yaml

kubectl -n kestrel rollout status deploy/kestrel-responder
```

## Smoke test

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
