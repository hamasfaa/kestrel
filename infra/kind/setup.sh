#!/usr/bin/env bash
# Bring the e2e fixtures up on an existing kind cluster: load the responder image, create the
# namespaces and secrets, install the chart with the dryRun:false e2e policy, and deploy the target,
# monitoring, client and fake-Discord workloads. The cluster itself is created by the caller
# (helm/kind-action in CI, `make e2e` locally) so this script is the one code path both share.
#
# Env overrides: KIND_CLUSTER (default kestrel-e2e), RESPONDER_IMAGE (default kestrel-responder:ci),
# KESTREL_E2E_TOKEN (default e2e-test-token). Requires kind, kubectl and helm on PATH.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
KIND_DIR="${ROOT}/infra/kind"

CLUSTER="${KIND_CLUSTER:-kestrel-e2e}"
IMAGE="${RESPONDER_IMAGE:-kestrel-responder:ci}"
TOKEN="${KESTREL_E2E_TOKEN:-e2e-test-token}"
DISCORD_URL="http://fake-discord.kestrel.svc.cluster.local:5678/"

echo ">> loading responder image ${IMAGE} into kind/${CLUSTER}"
kind load docker-image "${IMAGE}" --name "${CLUSTER}"

echo ">> creating namespaces"
# The responder namespace is pre-created (not by the chart) so the webhook-token Secret exists before
# the pod starts; label it protected to match the chart's own namespace.create path.
kubectl create namespace kestrel --dry-run=client -o yaml | kubectl apply -f -
kubectl label namespace kestrel kestrel.io/protected=true --overwrite
kubectl create namespace e2e-target --dry-run=client -o yaml | kubectl apply -f -
kubectl create namespace monitoring --dry-run=client -o yaml | kubectl apply -f -

echo ">> creating secrets"
kubectl -n kestrel create secret generic kestrel-webhook-token \
  --from-literal=webhook-token="${TOKEN}" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n kestrel create secret generic kestrel-discord \
  --from-literal=discord-url="${DISCORD_URL}" \
  --dry-run=client -o yaml | kubectl apply -f -

echo ">> installing chart"
helm upgrade --install kestrel "${ROOT}/deploy/kestrel" \
  --namespace kestrel \
  --values "${KIND_DIR}/values-e2e.yaml" \
  --set-file policy="${KIND_DIR}/policy-e2e.yaml" \
  --wait --timeout 180s

echo ">> deploying fixtures"
kubectl apply -f "${KIND_DIR}/manifests/"
kubectl -n e2e-target rollout status deploy/e2e-target --timeout=120s
kubectl -n monitoring rollout status deploy/e2e-monitoring --timeout=120s
kubectl -n kestrel rollout status deploy/fake-discord --timeout=120s
kubectl -n e2e-target wait --for=condition=Ready pod/e2e-client --timeout=120s

echo ">> e2e environment ready"
