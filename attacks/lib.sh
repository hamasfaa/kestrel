#!/usr/bin/env bash
# Shared helpers for the Kestrel attack scenarios. LAB ONLY: every action runs inside the lab
# cluster, from the `attacker` namespace against the `vuln-app` target. No public IPs, no host.
#
# At this stage (Sprint 1) the scripts only confirm that Falco detected the activity. Once the
# responder exists (Sprint 3) the same scripts also wait for the matching Kestrel Event.

set -euo pipefail

TARGET_NS="${TARGET_NS:-vuln-app}"
ATTACKER_NS="${ATTACKER_NS:-attacker}"
FALCO_NS="${FALCO_NS:-falco}"
TARGET_SVC="${TARGET_SVC:-vulnerable-app.${TARGET_NS}.svc}"
WAIT_SECONDS="${WAIT_SECONDS:-60}"

# kubectl is provided by the environment (Windows or WSL). Override with KUBECTL if needed.
KUBECTL="${KUBECTL:-kubectl}"

c_red=$'\033[31m'; c_grn=$'\033[32m'; c_dim=$'\033[2m'; c_rst=$'\033[0m'

now_ns() { date +%s%N; }

log()  { echo "${c_dim}[$(date +%H:%M:%S)]${c_rst} $*"; }
pass() { echo "${c_grn}PASS${c_rst} $*"; }
fail() { echo "${c_red}FAIL${c_rst} $*"; }

# Run a command inside the attacker pod.
in_attacker() { "${KUBECTL}" -n "${ATTACKER_NS}" exec deploy/attacker -- "$@"; }

# Send an injected command to the vulnerable app from the attacker pod.
# The app runs `ping -c 1 -W 2 <host>` through a shell, so "127.0.0.1; <cmd>" runs <cmd>.
# --data-urlencode handles the encoding, so the payload can contain spaces and shell metacharacters.
inject() {
  local cmd="$1"
  in_attacker curl -s -G "http://${TARGET_SVC}/api/diagnostics" \
    --data-urlencode "host=127.0.0.1; ${cmd}" >/dev/null || true
}

# Name of the current target pod.
target_pod() {
  "${KUBECTL}" -n "${TARGET_NS}" get pods \
    -l app.kubernetes.io/name=vulnerable-app \
    -o jsonpath='{.items[0].metadata.name}'
}

# Wait up to WAIT_SECONDS for a Falco alert whose rule and namespace both match.
# Falco logs JSON (json_output is on once Falcosidekick is enabled), so a line that contains both
# the exact rule string and the namespace is the alert we triggered.
wait_for_falco_rule() {
  local rule="$1" ns="$2" deadline
  deadline=$(( $(date +%s) + WAIT_SECONDS ))
  log "waiting for Falco rule: ${rule} (ns=${ns})"
  while [ "$(date +%s)" -lt "${deadline}" ]; do
    if "${KUBECTL}" -n "${FALCO_NS}" logs ds/falco -c falco --since="${WAIT_SECONDS}s" 2>/dev/null \
        | grep -F "\"rule\":\"${rule}\"" \
        | grep -qF "\"k8s.ns.name\":\"${ns}\""; then
      return 0
    fi
    sleep 2
  done
  return 1
}

# Ensure the target Deployment is present and Ready (a previous scenario may have terminated its pod).
ensure_target_ready() {
  "${KUBECTL}" -n "${TARGET_NS}" rollout status deploy/vulnerable-app --timeout=120s >/dev/null
}

# Standard scenario wrapper: prints a header, records the start time, runs the attack, then checks
# detection. Usage: run_scenario <number> <title> <rule> <attack_fn>
run_scenario() {
  local num="$1" title="$2" rule="$3" attack_fn="$4"
  echo
  echo "=== Scenario ${num}: ${title} ==="
  ensure_target_ready
  local start_ns; start_ns=$(now_ns)
  log "attack_start_ns=${start_ns}"
  "${attack_fn}"
  if wait_for_falco_rule "${rule}" "${TARGET_NS}"; then
    pass "detected: ${rule}"
    return 0
  fi
  fail "not detected within ${WAIT_SECONDS}s: ${rule}"
  return 1
}
