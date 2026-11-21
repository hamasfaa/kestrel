#!/usr/bin/env bash
# Scenario 1: interactive shell in a container (MITRE T1609). LAB ONLY.
# This is the Kubernetes exec API itself, so it is launched from the operator shell, not via the
# command-injection entry point. `script -qc` allocates a pseudo-terminal non-interactively so the
# "Terminal shell in container" rule (which requires an attached terminal) fires.
set -euo pipefail
cd "$(dirname "$0")" && . ./lib.sh

attack() {
  local pod; pod=$(target_pod)
  log "opening a shell with a terminal in ${pod}"
  "${KUBECTL}" -n "${TARGET_NS}" exec "${pod}" -- script -qc 'id; hostname' /dev/null || true
}

run_scenario 1 "Interactive shell in container" "Terminal shell in container" attack
