#!/usr/bin/env bash
# Scenario 1: interactive shell in a container (MITRE T1609). LAB ONLY.
# This is the Kubernetes exec API itself, so it is launched from the operator shell, not via the
# command-injection entry point.
#
# "Terminal shell in container" needs three things at once: a shell process, an attached terminal
# (proc.tty != 0), and the shell spawned directly by the container runtime (container_entrypoint,
# e.g. parent = containerd-shim). So the shell must be run with `kubectl exec -it`, not nested under
# a tool like `script` (which would make the parent `script`, failing container_entrypoint).
#
# A real TTY is needed on the client. In an interactive terminal `kubectl exec -it` provides it
# directly (via winpty on Git Bash). When driven non-interactively the PTY allocation can be racy,
# so the exec is retried until Falco reports the rule.
set -euo pipefail
cd "$(dirname "$0")" && . ./lib.sh

RULE="Terminal shell in container"

attack() {
  local pod; pod=$(target_pod)
  local tty_wrapper=""
  command -v winpty >/dev/null 2>&1 && tty_wrapper="winpty"
  local attempt
  for attempt in 1 2 3 4 5; do
    log "exec -it shell (attempt ${attempt})"
    # Output is left attached to the terminal on purpose: redirecting it can break the winpty PTY.
    ${tty_wrapper} "${KUBECTL}" -n "${TARGET_NS}" exec -it "${pod}" -- bash -c 'id; hostname; sleep 1' || true
    if "${KUBECTL}" -n "${FALCO_NS}" logs ds/falco -c falco --since=25s 2>/dev/null \
        | grep -F "\"rule\":\"${RULE}\"" | grep -qF "\"k8s.ns.name\":\"${TARGET_NS}\""; then
      return 0
    fi
    sleep 2
  done
}

run_scenario 1 "Interactive shell in container" "${RULE}" attack \
  KestrelFlagged
