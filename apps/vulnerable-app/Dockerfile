# INTENTIONALLY VULNERABLE, LAB ONLY.
# This image is deliberately weak (root user, extra network tools, writable filesystem).
# Do not reuse it as a template. The hardened image pattern lives in responder/ (ADR-0006).

# python:3.13-slim-trixie, pinned by digest (resolved 2026-11-21)
FROM python:3.15-slim-trixie@sha256:65a65fc7b30b06cb6df4930fd4650697cb23f4c2698ab81fc87e4b031bc36928

LABEL org.opencontainers.image.title="kestrel-vulnerable-app" \
      org.opencontainers.image.description="INTENTIONALLY VULNERABLE, LAB ONLY. Command injection target for the Kestrel lab." \
      org.opencontainers.image.source="https://github.com/hamasfaa/kestrel"

# Deliberate: tools an attacker needs for the scenarios.
#   bash               reverse shell via /dev/tcp (scenario 3)
#   curl               payload download (4), API recon (5)
#   iputils-ping       the "legitimate" feature
#   netcat-traditional nc -e for the Netcat RCE rule (scenario 3 variant, D-06)
RUN apt-get update \
 && apt-get install -y --no-install-recommends bash curl iputils-ping netcat-traditional \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt

COPY src/ src/
ENV PYTHONPATH=/app/src \
    PYTHONUNBUFFERED=1

EXPOSE 8080
# Deliberate: no USER instruction, so the app runs as root (scenario 2 reads /etc/shadow).
CMD ["uvicorn", "vulnerable_app.main:app", "--host", "0.0.0.0", "--port", "8080"]
