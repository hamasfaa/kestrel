#!/usr/bin/env bash
# Shared helpers for the Kestrel attack scenarios. LAB ONLY: every action runs inside the lab
# cluster, from the `attacker` namespace against the `vuln-app` target. No public IPs, no host.
#
# The scripts confirm that Falco detected the activity, and — when EXPECT_RESPONSE=1 (the default,
# S3-09) — that the responder produced the matching Kestrel Events and evidence. Set EXPECT_RESPONSE=0
# to run against a dry-run policy, which emits no Events (actions short-circuit before any write).

set -euo pipefail

TARGET_NS="${TARGET_NS:-vuln-app}"
ATTACKER_NS="${ATTACKER_NS:-attacker}"
FALCO_NS="${FALCO_NS:-falco}"
TARGET_SVC="${TARGET_SVC:-vulnerable-app.${TARGET_NS}.svc}"
WAIT_SECONDS="${WAIT_SECONDS:-60}"
# Assert Kestrel Events/evidence after detection. 0 for a dry-run policy (no Events are emitted).
EXPECT_RESPONSE="${EXPECT_RESPONSE:-1}"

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

# Wait up to WAIT_SECONDS for a Kestrel Event (by reason) on a specific pod in the target namespace.
# Events survive the pod (terminate keeps them queryable), so this works even after KestrelTerminated.
wait_for_kestrel_event() {
  local pod="$1" reason="$2" deadline
  deadline=$(( $(date +%s) + WAIT_SECONDS ))
  log "waiting for Kestrel Event: ${reason} on ${pod}"
  while [ "$(date +%s)" -lt "${deadline}" ]; do
    if "${KUBECTL}" -n "${TARGET_NS}" get events \
        --field-selector "reason=${reason},involvedObject.name=${pod}" \
        -o name 2>/dev/null | grep -q .; then
      return 0
    fi
    sleep 2
  done
  return 1
}

# Assert collect_evidence succeeded: the pod carries the kestrel.io/evidence-sha256 annotation whose
# value is the manifest digest. Only meaningful while the pod still exists (not after terminate).
assert_evidence_annotation() {
  local pod="$1" digest
  digest=$("${KUBECTL}" -n "${TARGET_NS}" get pod "${pod}" \
    -o jsonpath='{.metadata.annotations.kestrel\.io/evidence-sha256}' 2>/dev/null || true)
  [ -n "${digest}" ] && log "evidence digest on ${pod}: ${digest}"
}

# After detection, assert the Kestrel Events for the scenario (space-separated reasons), and the
# evidence annotation when KestrelEvidenceCollected is expected and the pod is not terminated.
assert_kestrel_response() {
  local pod="$1"; shift
  local reasons=("$@") reason rc=0
  for reason in "${reasons[@]}"; do
    if wait_for_kestrel_event "${pod}" "${reason}"; then
      pass "Kestrel Event: ${reason}"
    else
      fail "no Kestrel Event ${reason} within ${WAIT_SECONDS}s"
      rc=1
    fi
  done
  if printf '%s\n' "${reasons[@]}" | grep -q '^KestrelEvidenceCollected$' \
     && ! printf '%s\n' "${reasons[@]}" | grep -q '^KestrelTerminated$'; then
    if assert_evidence_annotation "${pod}"; then
      pass "evidence annotation present"
    else
      fail "no kestrel.io/evidence-sha256 annotation on ${pod}"
      rc=1
    fi
  fi
  return "${rc}"
}

# Ensure the target Deployment is present and Ready (a previous scenario may have terminated its pod).
ensure_target_ready() {
  "${KUBECTL}" -n "${TARGET_NS}" rollout status deploy/vulnerable-app --timeout=120s >/dev/null
}

# Standard scenario wrapper: prints a header, records the start time, runs the attack, waits for
# Falco detection, then (when EXPECT_RESPONSE=1) asserts the scenario's Kestrel Events and evidence.
# Usage: run_scenario <number> <title> <rule> <attack_fn> [expected_kestrel_reasons...]
run_scenario() {
  local num="$1" title="$2" rule="$3" attack_fn="$4"; shift 4
  local expected=("$@")
  echo
  echo "=== Scenario ${num}: ${title} ==="
  ensure_target_ready
  local pod; pod=$(target_pod)  # capture before the attack: terminate may replace it
  local start_ns; start_ns=$(now_ns)
  log "target_pod=${pod} attack_start_ns=${start_ns}"
  "${attack_fn}"
  if ! wait_for_falco_rule "${rule}" "${TARGET_NS}"; then
    fail "not detected within ${WAIT_SECONDS}s: ${rule}"
    return 1
  fi
  pass "detected: ${rule}"
  if [ "${EXPECT_RESPONSE}" = "1" ] && [ "${#expected[@]}" -gt 0 ]; then
    assert_kestrel_response "${pod}" "${expected[@]}" || return 1
  fi
  return 0
}
