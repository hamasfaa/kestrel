#!/usr/bin/env bash
# Delete the e2e kind cluster. Safe to run when the cluster does not exist.
# Env: KIND_CLUSTER (default kestrel-e2e). Requires kind on PATH.
set -euo pipefail

CLUSTER="${KIND_CLUSTER:-kestrel-e2e}"
echo ">> deleting kind cluster ${CLUSTER}"
kind delete cluster --name "${CLUSTER}"
