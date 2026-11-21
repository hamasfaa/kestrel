#!/usr/bin/env bash
# Scenario 1: interactive shell in a container (MITRE T1609). LAB ONLY.
# This is the Kubernetes exec API itself, so it is launched from the operator shell, not via the
# command-injection entry point.
#
# "Terminal shell in container" needs three things at once: a shell process, an attached terminal
# (proc.tty != 0), and the shell spawned directly by the container runtime (container_entrypoint,
# e.g. parent = containerd-shim). So the shell must be run with `kubectl exec -it`, not nested under
# a tool like `script` (which would make the parent `script`, failing container_entrypoint).
# On Windows/Git Bash a PTY is provided by winpty.
set -euo pipefail
cd "$(dirname "$0")" && . ./lib.sh

attack() {
  local pod; pod=$(target_pod)
  log "opening a shell with a terminal in ${pod}"
  local tty_wrapper=""
  if command -v winpty >/dev/null 2>&1; then
    tty_wrapper="winpty"
  fi
  ${tty_wrapper} "${KUBECTL}" -n "${TARGET_NS}" exec -it "${pod}" -- bash -c 'id; hostname' \
    2>/dev/null || true
}

run_scenario 1 "Interactive shell in container" "Terminal shell in container" attack
