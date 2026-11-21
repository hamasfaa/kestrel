# syntax=docker/dockerfile:1
#
# Multi-stage build for the Kestrel responder (NFR-SEC-02, ADR-0006).
# Builder uses Debian 13's own python3 so the virtualenv interpreter and ABI match the distroless
# runtime (both are Debian 13 / CPython 3.13.5). Compiled wheels (pydantic-core) built against one
# would fail to import on a mismatched other. All bases pinned by digest (resolved 2026-11-21).

# ---- stage 1: build the virtualenv -----------------------------------------
FROM debian:13-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2 AS builder

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# uv, pinned by digest, copied from its official image (no network install step).
COPY --from=ghcr.io/astral-sh/uv:0.13.9@sha256:d3b601f0c7b118bc1753febf7c41cc80981df678445e0254284eecf84db79a7d /uv /usr/local/bin/uv

ENV UV_PYTHON=python3.13 \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

WORKDIR /app

# Dependencies first, for layer caching: this layer is rebuilt only when the lockfile changes.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

# Then the project itself, installed non-editable so it is copied into the venv (the runtime gets
# only /opt/venv, not the source tree, so an editable .pth would dangle).
COPY src/ src/
RUN uv sync --frozen --no-dev --no-editable

# ---- stage 2: distroless runtime, non-root, no shell -----------------------
FROM gcr.io/distroless/python3-debian13:nonroot@sha256:6c4cb3bfa4b555429dd19541796a6ba6b30c84675b460bd0bd5072f7d5bdae71

LABEL org.opencontainers.image.title="kestrel-responder" \
      org.opencontainers.image.description="Runtime threat-response controller for the Kestrel lab." \
      org.opencontainers.image.source="https://github.com/hamasfaa/kestrel"

# Only the built virtualenv crosses from the builder; no shell, no package manager, no build tools.
COPY --from=builder /opt/venv /opt/venv

ENV PYTHONPATH=/opt/venv/lib/python3.13/site-packages \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

EXPOSE 8080
# Base image already runs as the non-root user.
ENTRYPOINT ["/usr/bin/python3.13", "-m", "uvicorn", "kestrel.asgi:app", "--host", "0.0.0.0", "--port", "8080"]
