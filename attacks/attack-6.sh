#!/usr/bin/env bash
# Scenario 6: outbound connection to a "mining pool" port (MITRE T1496). LAB ONLY.
# A plain TCP connect to the fake pool on 3333, with no stdio redirection, so only the custom rule
# fires (not the reverse shell rule). The custom rule is installed in S1-08; until then this
# scenario is expected to report "not detected".
set -euo pipefail
cd "$(dirname "$0")" && . ./lib.sh

POOL_HOST="attacker.${ATTACKER_NS}.svc"
POOL_PORT="${POOL_PORT:-3333}"

attack() {
  log "connecting to fake mining pool ${POOL_HOST}:${POOL_PORT}"
  inject "python3 -c 'import socket,time; s=socket.create_connection((\"${POOL_HOST}\",${POOL_PORT}),timeout=5); time.sleep(10); s.close()'"
}

run_scenario 6 "Outbound connection to mining pool port" \
  "Kestrel Outbound Connection to Mining Pool Port" attack \
  KestrelFlagged KestrelIsolated KestrelEvidenceCollected KestrelTerminated
