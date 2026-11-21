# ADR-0006: Container base image for the responder

- Status: Accepted (2026-11-21, decided by the D-12 rule after V-12)
- Date: 2026-11-21
- Related: NFR-SEC-02, NFR-SUP-01, R-10

## Context

The brief asks for a multi-stage build with a minimal base (distroless Python or slim), non-root, no build tools in the final image, and a Python version that is the latest stable, at least 3.12.

Distroless Python images take their interpreter from the Debian release they are built on, so the Python minor version is fixed by that Debian release, not by our choice. The Debian 12 based image ships an interpreter older than 3.12 (`VERIFY` exact version on the pinned digest). A Debian 13 based variant may ship a newer one (`VERIFY` that it exists and which version it carries). The virtualenv built in stage 1 must use the same interpreter version and ABI as stage 2, or compiled wheels such as `pydantic-core` fail to import.

## Options

1. **Distroless Python (Debian 13 variant, if available and at least 3.12).** Pros: no shell, no package manager, small attack surface, strong story for the portfolio. Cons: Python version follows Debian, not "latest stable"; debugging needs ephemeral containers; builder stage must match the same interpreter.
2. **Official `python:<latest>-slim` as both builder and runtime.** Pros: exact latest Python, simple to build, same interpreter in both stages. Cons: includes a shell and `apt`/`dpkg`; larger surface; more CVEs for Trivy to report.
3. **`python:<latest>-slim` builder, runtime from a minimal distroless base (for example `distroless/cc`) with the interpreter copied in.** Pros: latest Python and no shell. Cons: fragile (shared library dependencies must be copied by hand), harder for a reviewer to audit.
4. **Chainguard / Wolfi Python images.** Pros: minimal, frequent updates, recent Python. Cons: free tier tag and pinning policies change over time (`VERIFY` before choosing); another vendor to explain.

## Decision

**Option 1: `gcr.io/distroless/python3-debian13:nonroot`, Python 3.13.** Checked on 2026-11-21 (V-12):

- Latest stable CPython is 3.15.2 (endoflife.date).
- Debian 13 (trixie) ships `python3` 3.13.5 (packages.debian.org), so the distroless Debian 13 image carries Python 3.13. The image exists with `latest` and `nonroot` tags (gcr.io tag list).
- 3.13 is above the 3.12 floor and supported upstream until 2029-10.

The project pins Python 3.13 (`responder/.python-version`, `requires-python = ">=3.13"`). The Dockerfile (S2-09) builds the virtualenv in a `debian:13-slim` stage with Debian's own `python3`, so the interpreter path and ABI match the distroless runtime; it does not use `python:3.13-slim`, whose interpreter lives in `/usr/local`. The runtime base is pinned by digest when the Dockerfile is written.

The rule this decision applied (accepted as D-12):

- If a distroless image with Python at least 3.12 exists: **option 1**, and pin the project's Python minor to that interpreter. Note in the README that "latest stable" yields to "minimal base" here.
- Otherwise: **option 2**, hardened (non-root UID, read-only root FS, no capabilities, remove `pip` from the final image), and Trivy decides whether the CVE count is acceptable.

Pin the chosen base by digest, not by tag.

## Consequences

- `pyproject.toml` `requires-python` and `.python-version` follow the chosen interpreter.
- Dependabot (or Renovate) watches the base image digest.
- Debugging a distroless pod requires `kubectl debug` with an ephemeral container, which the runbook mentions for operators (not for the responder's own RBAC).
