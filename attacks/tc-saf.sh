#!/usr/bin/env bash
# TC-SAF-01..06: responder safety checks driven by synthetic Falco events (FR-SAF-*). LAB ONLY.
#
# Unlike attack-*.sh (which go through Falco), this posts crafted events straight to the responder
# webhook, so it exercises the safety gates deterministically without waiting on detection. It reads
# counters from /metrics before and after each case and asserts the delta.
#
# Requires:
#   - the responder deployed (deploy/kestrel) and reachable,
#   - KESTREL_WEBHOOK_TOKEN set to the shared webhook token,
#   - the target pod from TARGET_NS running (for the container-id cases).
set -uo pipefail
cd "$(dirname "$0")" || exit 1
. ./lib.sh

RESP_NS="${RESP_NS:-kestrel}"
PF_PORT="${PF_PORT:-18080}"
# The webhook returns 202 and the incident is processed on a worker thread, so counters lag the POST.
# Wait this long after a burst before reading the "after" counter so the workers have drained.
SETTLE="${SETTLE:-3}"
BASE="http://127.0.0.1:${PF_PORT}"
TOKEN="${KESTREL_WEBHOOK_TOKEN:?set KESTREL_WEBHOOK_TOKEN to the responder webhook token}"

pf_pid=""
start_pf() {
  "${KUBECTL}" -n "${RESP_NS}" port-forward svc/kestrel-responder "${PF_PORT}:8080" \
    >/dev/null 2>&1 &
  pf_pid=$!
  sleep 3
}
stop_pf() { [ -n "${pf_pid}" ] && kill "${pf_pid}" 2>/dev/null || true; }
trap stop_pf EXIT

# metric <metric_name> [label_substring] -> current value (0 if absent)
# The value is the last field: a label value can contain spaces (e.g. rule="Read sensitive file
# untrusted"), which would push the value out of a fixed column, so read $NF, not $2.
metric() {
  local name="$1" label="${2:-}"
  curl -s "${BASE}/metrics" \
    | grep -F "${name}" | grep -F "${label}" \
    | awk '{print $NF}' | head -1 | grep -E '^[0-9.e+-]+$' || echo 0
}

# post <token> <json> -> HTTP status code
post() {
  curl -s -o /dev/null -w '%{http_code}' -XPOST "${BASE}/v1/events/falco" \
    -H "X-Kestrel-Token: $1" -H 'content-type: application/json' --data "$2"
}

# post_file <token> <path> -> HTTP status code. For bodies too large to pass as a shell argument
# (the oversize case trips the argv limit on Git Bash / Windows), so the body is read from a file.
post_file() {
  curl -s -o /dev/null -w '%{http_code}' -XPOST "${BASE}/v1/events/falco" \
    -H "X-Kestrel-Token: $1" -H 'content-type: application/json' --data-binary @"$2"
}

# event <rule> <ns> <pod> [container_id] -> synthetic Falco event JSON on stdout
event() {
  local rule="$1" ns="$2" pod="$3" cid="${4:-}" now extra=""
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  [ -n "${cid}" ] && extra=",\"container.id\":\"${cid}\""
  printf '{"rule":"%s","priority":"Warning","output":"synthetic","time":"%s","source":"syscall","output_fields":{"k8s.ns.name":"%s","k8s.pod.name":"%s"%s}}' \
    "${rule}" "${now}" "${ns}" "${pod}" "${extra}"
}

expect() {  # expect <label> <got> <want>
  if [ "$2" = "$3" ]; then pass "$1 ($2)"; else fail "$1: got $2, want $3"; rc=1; fi
}

rc=0
start_pf

# TC-SAF-05: spoofed webhook -> 401 (no token), 401 (wrong token), 413 (oversize body).
echo; echo "=== TC-SAF-05: spoofed webhook ==="
body="$(event 'Terminal shell in container' "${TARGET_NS}" p)"
expect "no token" "$(post '' "${body}")" 401
expect "wrong token" "$(post 'nope' "${body}")" 401
bigfile="$(mktemp)"
{ printf '{"x":"'; head -c 200000 </dev/zero | tr '\0' A; printf '"}'; } >"${bigfile}"  # ~200 KB
expect "oversize body" "$(post_file "${TOKEN}" "${bigfile}")" 413
rm -f "${bigfile}"

# TC-SAF-01: protected namespace -> events_ignored{reason=protected_namespace}, no action.
echo; echo "=== TC-SAF-01: protected namespace ==="
before="$(metric kestrel_events_ignored_total 'reason="protected_namespace"')"
post "${TOKEN}" "$(event 'Terminal shell in container' monitoring some-pod)" >/dev/null
sleep "${SETTLE}"
after="$(metric kestrel_events_ignored_total 'reason="protected_namespace"')"
expect "protected_namespace +1" "$(awk "BEGIN{print ${after}-${before}}")" 1

# TC-SAF-06: stale event (container.id not in the pod) -> events_ignored{container_mismatch}.
echo; echo "=== TC-SAF-06: stale event / container mismatch ==="
pod="$(target_pod)"
before="$(metric kestrel_events_ignored_total 'reason="container_mismatch"')"
post "${TOKEN}" "$(event 'Read sensitive file untrusted' "${TARGET_NS}" "${pod}" ffffffffffff)" >/dev/null
sleep "${SETTLE}"
after="$(metric kestrel_events_ignored_total 'reason="container_mismatch"')"
expect "container_mismatch +1" "$(awk "BEGIN{print ${after}-${before}}")" 1

# TC-SAF-04: dedup -> same (rule, ns, pod) 5x fast -> 4 deduplicated.
echo; echo "=== TC-SAF-04: dedup ==="
rule_sf="Read sensitive file untrusted"
# Unique pod per run so a re-run within the 60s dedup window starts a fresh key (otherwise all 5
# would dedup against the previous run and the delta would be 5, not 4).
dedup_pod="dedup-pod-$$"
before="$(metric kestrel_events_deduplicated_total "rule=\"${rule_sf}\"")"
for _ in 1 2 3 4 5; do
  post "${TOKEN}" "$(event "${rule_sf}" "${TARGET_NS}" "${dedup_pod}")" >/dev/null
done
sleep "${SETTLE}"
after="$(metric kestrel_events_deduplicated_total "rule=\"${rule_sf}\"")"
expect "deduplicated +4" "$(awk "BEGIN{print ${after}-${before}}")" 4

# TC-SAF-02: event flood -> 200 distinct pods fast -> most rate_limited.
echo; echo "=== TC-SAF-02: event flood / rate limit ==="
before="$(metric kestrel_events_ignored_total 'reason="rate_limited"')"
for i in $(seq 1 200); do
  post "${TOKEN}" "$(event "${rule_sf}" "${TARGET_NS}" "flood-${i}")" >/dev/null
done
sleep "${SETTLE}"
after="$(metric kestrel_events_ignored_total 'reason="rate_limited"')"
limited="$(awk "BEGIN{print ${after}-${before}}")"
if awk "BEGIN{exit !(${limited} > 0)}"; then
  pass "rate_limited incidents: ${limited} (capacity+refill acted, rest limited)"
else
  fail "no rate_limited incidents (expected most of 200 limited)"; rc=1
fi

echo
echo "TC-SAF-03 (dry-run inert) runs through a full scenario: with the shipped dry-run policy run"
echo "  EXPECT_RESPONSE=0 ./attack-4.sh  and confirm no evidence files on the PVC and no pod change."
echo
[ "${rc}" -eq 0 ] && pass "TC-SAF synthetic cases passed" || fail "some TC-SAF cases failed"
exit "${rc}"
