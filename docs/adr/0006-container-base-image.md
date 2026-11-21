# ADR-0006: Container base image for the responder

- Status: Proposed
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

## Decision (proposed)

Decide after checking V-12 and the Python version in the distroless Debian 13 image:

- If a distroless image with Python at least 3.12 exists: **option 1**, and pin the project's Python minor to that interpreter. Note in the README that "latest stable" yields to "minimal base" here.
- Otherwise: **option 2**, hardened (non-root UID, read-only root FS, no capabilities, remove `pip` from the final image), and Trivy decides whether the CVE count is acceptable.

Pin the chosen base by digest, not by tag.

## Consequences

- `pyproject.toml` `requires-python` and `.python-version` follow the chosen interpreter.
- Dependabot (or Renovate) watches the base image digest.
- Debugging a distroless pod requires `kubectl debug` with an ephemeral container, which the runbook mentions for operators (not for the responder's own RBAC).
