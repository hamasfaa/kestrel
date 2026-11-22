#!/usr/bin/env bash
# Scenario 2: read /etc/shadow via command injection (MITRE T1003.008). LAB ONLY.
set -euo pipefail
cd "$(dirname "$0")" && . ./lib.sh

attack() {
  log "injecting: cat /etc/shadow"
  inject 'cat /etc/shadow'
}

run_scenario 2 "Read sensitive file via command injection" "Read sensitive file untrusted" attack \
  KestrelFlagged KestrelIsolated KestrelEvidenceCollected
