#!/usr/bin/env bash
# Kestrel MTTR benchmark (S5-05). LAB ONLY. Runs each attack scenario RUNS times against a FRESH
# target pod and records the responder's per-incident response latency for the MTTR notebook (S5-06).
#
# Why a fresh pod per run: the responder deduplicates one incident per (rule, namespace, pod) within
# the 60 s dedup window (FR-SAF-01). Repeating an identical attack on the same pod would be dropped as
# a duplicate. `kubectl rollout restart` gives each run a new pod name, so every run is its own
# incident -- and a fresh victim per incident is also the realistic case.
#
# What is measured: each action emits a JSON audit line (obs/audit.py) carrying
# latency.detection_to_response_s = (action finished - Falco event time). Per incident the response
# completes at its last action, so the parser takes the max over the incident's actions. The authority
# is the responder's own clock, not this script's polling.
#
# Usage:   RUNS=20 ./benchmark/run-benchmark.sh
# Env:
#   RUNS          runs per scenario (default 20)
#   SCENARIOS     space-separated scenario numbers (default "1 2 3 4 5 6")
#   WAIT_SECONDS  per-run detection/response wait, exported to the attack scripts (default 45)
#   OUTDIR        output directory (default benchmark/results)
#   KUBECTL       kubectl binary (default kubectl)
set -euo pipefail
cd "$(dirname "$0")/.." || exit 1

RUNS="${RUNS:-20}"
SCENARIOS="${SCENARIOS:-1 2 3 4 5 6}"
WAIT_SECONDS="${WAIT_SECONDS:-45}"
OUTDIR="${OUTDIR:-benchmark/results}"
KUBECTL="${KUBECTL:-kubectl}"
TARGET_NS="${TARGET_NS:-vuln-app}"
RESP_NS="${RESP_NS:-kestrel}"
PY="${PY:-python}"

export WAIT_SECONDS KUBECTL TARGET_NS

ts="$(date +%Y%m%d-%H%M%S)"
mkdir -p "${OUTDIR}"
audit_log="${OUTDIR}/audit-${ts}.log"
runs_jsonl="${OUTDIR}/runs-${ts}.jsonl"
env_json="${OUTDIR}/env-${ts}.json"
result_jsonl="${OUTDIR}/mttr-${ts}.jsonl"

: >"${runs_jsonl}"

echo "== Kestrel MTTR benchmark =="
echo "runs/scenario=${RUNS} scenarios=[${SCENARIOS}] wait=${WAIT_SECONDS}s out=${OUTDIR}"

# --- environment ---------------------------------------------------------------------------------
echo "Recording environment -> ${env_json}"
node_json="$("${KUBECTL}" get nodes -o json)"
ver_json="$("${KUBECTL}" version -o json 2>/dev/null || echo '{}')"
top_node="$("${KUBECTL}" top nodes --no-headers 2>/dev/null || echo 'unavailable')"
dry_run="$("${KUBECTL}" -n "${RESP_NS}" get configmap -o name >/dev/null 2>&1 && \
  "${KUBECTL}" -n "${RESP_NS}" exec deploy/kestrel-responder -- sh -c 'echo ${KESTREL_FORCE_DRY_RUN:-unset}' 2>/dev/null || echo 'unknown')"
versions_env="$(cat infra/versions.env 2>/dev/null || true)"

NODE_JSON="${node_json}" VER_JSON="${ver_json}" TOP_NODE="${top_node}" \
DRY_RUN="${dry_run}" VERSIONS_ENV="${versions_env}" \
RUNS="${RUNS}" SCENARIOS="${SCENARIOS}" WAIT_SECONDS="${WAIT_SECONDS}" TS="${ts}" \
"${PY}" -I -c '
import json, os
node = json.loads(os.environ["NODE_JSON"])["items"][0]
ver = json.loads(os.environ["VER_JSON"] or "{}")
n = node["status"]
env = {
    "timestamp": os.environ["TS"],
    "runs_per_scenario": int(os.environ["RUNS"]),
    "scenarios": os.environ["SCENARIOS"].split(),
    "wait_seconds": int(os.environ["WAIT_SECONDS"]),
    "node": {
        "name": node["metadata"]["name"],
        "kubelet_version": n["nodeInfo"]["kubeletVersion"],
        "os_image": n["nodeInfo"]["osImage"],
        "kernel": n["nodeInfo"]["kernelVersion"],
        "container_runtime": n["nodeInfo"]["containerRuntimeVersion"],
        "architecture": n["nodeInfo"]["architecture"],
        "capacity_cpu": n["capacity"]["cpu"],
        "capacity_memory": n["capacity"]["memory"],
    },
    "server_version": ver.get("serverVersion", {}).get("gitVersion", "unknown"),
    "client_version": ver.get("clientVersion", {}).get("gitVersion", "unknown"),
    "top_node_at_start": os.environ["TOP_NODE"].strip(),
    "responder_force_dry_run": os.environ["DRY_RUN"].strip(),
    "pinned_versions": os.environ["VERSIONS_ENV"],
}
print(json.dumps(env, indent=2))
' >"${env_json}"

# --- capture the responder audit stream for the whole run ----------------------------------------
echo "Capturing responder logs -> ${audit_log}"
"${KUBECTL}" -n "${RESP_NS}" logs -f deploy/kestrel-responder --since=5s >"${audit_log}" 2>/dev/null &
cap_pid=$!
# Stop the capture on any exit.
trap 'kill "${cap_pid}" 2>/dev/null || true' EXIT

ensure_target() {
  "${KUBECTL}" -n "${TARGET_NS}" rollout restart deploy/vulnerable-app >/dev/null
  "${KUBECTL}" -n "${TARGET_NS}" rollout status deploy/vulnerable-app --timeout=120s >/dev/null
}

current_pod() {
  "${KUBECTL}" -n "${TARGET_NS}" get pods -l app.kubernetes.io/name=vulnerable-app \
    -o jsonpath='{.items[0].metadata.name}'
}

# --- run the scenarios ---------------------------------------------------------------------------
for s in ${SCENARIOS}; do
  script="attacks/attack-${s}.sh"
  if [ ! -f "${script}" ]; then
    echo "skip scenario ${s}: ${script} not found"
    continue
  fi
  echo "--- scenario ${s} (${RUNS} runs) ---"
  for ((r = 1; r <= RUNS; r++)); do
    ensure_target
    pod="$(current_pod)"
    start_ns="$(date +%s%N)"
    rc=0
    bash "${script}" >/dev/null 2>&1 || rc=$?
    printf '{"scenario":%d,"run":%d,"pod":"%s","start_ns":%d,"attack_rc":%d}\n' \
      "${s}" "${r}" "${pod}" "${start_ns}" "${rc}" >>"${runs_jsonl}"
    printf '  run %2d/%d pod=%s rc=%d\n' "${r}" "${RUNS}" "${pod}" "${rc}"
  done
done

# Give the responder a moment to flush the last audit lines, then stop the capture.
sleep 5
kill "${cap_pid}" 2>/dev/null || true
trap - EXIT

# --- parse into a per-incident dataset -----------------------------------------------------------
echo "Parsing audit -> ${result_jsonl}"
"${PY}" -I benchmark/parse-audit.py \
  --audit "${audit_log}" --runs "${runs_jsonl}" --out "${result_jsonl}"

echo
echo "Done."
echo "  environment : ${env_json}"
echo "  dataset     : ${result_jsonl}"
echo "  raw audit   : ${audit_log}"
echo "Feed ${result_jsonl} to the MTTR notebook (S5-06)."
