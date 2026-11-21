# Attack tooling for the Kestrel lab. LAB ONLY, runs inside the cluster against lab targets.
# Hosts the listeners the scenarios connect back to: reverse shell catcher, payload server,
# and a fake "mining pool". No exploit code lives here; attacks are driven from attacks/.

# debian:13-slim (trixie), pinned by digest (resolved 2026-11-21)
FROM debian:13-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2

LABEL org.opencontainers.image.title="kestrel-attacker" \
      org.opencontainers.image.description="LAB ONLY. Attacker-side listeners for the Kestrel lab." \
      org.opencontainers.image.source="https://github.com/hamasfaa/kestrel"

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bash curl socat python3 busybox-static netcat-openbsd ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Scenario 4 payload: a real static binary the target downloads and runs. busybox-static prints
# usage and exits, so it is harmless, but executing it still trips "Drop and execute new binary".
RUN cp /bin/busybox /payload-bin \
 && mkdir -p /payload \
 && cp /bin/busybox /payload/payload \
 && chmod 0755 /payload/payload

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

# 9001 reverse shell catcher | 8000 payload server | 3333,4444 fake mining pool
EXPOSE 9001 8000 3333 4444
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
