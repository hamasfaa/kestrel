#!/usr/bin/env bash
# LAB ONLY. Starts the attacker-side listeners and keeps the container alive.
# Each listener logs to /var/log/attacker so the attack scripts can confirm a connection landed.
set -euo pipefail

mkdir -p /var/log/attacker

log() { echo "[attacker] $*"; }

# Reverse shell catcher (scenario 3). -k keeps listening across connections; whatever the shell
# sends is appended to a log. Interactive sessions are driven from the attack script via socat.
reverse_shell_catcher() {
  while true; do
    socat -u TCP-LISTEN:9001,reuseaddr,fork OPEN:/var/log/attacker/revshell.log,creat,append || true
    sleep 1
  done
}

# Payload server (scenario 4). Serves /payload/payload (a static busybox) over HTTP.
payload_server() {
  exec python3 -m http.server 8000 --directory /payload
}

# Fake mining pool (scenario 6). Accepts connections on miner-style ports and holds them briefly.
fake_pool() {
  local port="$1"
  while true; do
    socat TCP-LISTEN:"${port}",reuseaddr,fork SYSTEM:'sleep 120' || true
    sleep 1
  done
}

log "starting reverse shell catcher on :9001"
reverse_shell_catcher &
log "starting fake mining pool on :3333 and :4444"
fake_pool 3333 &
fake_pool 4444 &
log "starting payload server on :8000"
payload_server &

# Exit if any listener dies, so Kubernetes restarts the pod with all of them back up.
wait -n
log "a listener exited; stopping so Kubernetes can restart the pod"
exit 1
