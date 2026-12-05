# Testing, Benchmarking and CI

Version 0.1 (draft). Implements NFR-QUA-01..03, NFR-SUP-01..03 and the measurement side of G5.

## 1. Test layers

| Layer | Runs where | Kubernetes | Falco | Purpose |
|---|---|---|---|---|
| Unit | CI + local | Fake gateways (in-memory) | No | Logic: parsing, policy, safeguards, actions, formatting. |
| Component | CI + local | `MagicMock` of `CoreV1Api` / `NetworkingV1Api` | No | Gateway code builds the exact API calls (patch bodies, preconditions, field selectors). |
| E2E | CI (kind) | Real API server | No; synthetic payloads | Actions really change cluster state; dry-run really does not. |
| Scenario | Lab host (k3s on WSL2, ADR-0007) | Real | Real | Detection + response per scenario; produces benchmark data. |

## 2. Unit and component tests

Coverage is reported (`pytest --cov --cov-report=xml`) with statement and branch coverage. The baseline reached 100% on both, so the threshold is pinned there: `[tool.coverage.report] fail_under = 100` (with `precision = 2`, so 99.99% does not round up to a passing 100) in `responder/pyproject.toml`. Every `pytest --cov` run — local and the CI `test` job — fails below it; new code must keep its failure paths covered.

Minimum cases:

- **models/falco:** priority parsing (case), nanosecond time parsing, missing ns/pod, invalid DNS names, extra fields allowed.
- **policy:** every validation rule V1..V8 with a failing example; first-match-wins; AND semantics; tags any-of; minPriority boundaries; mandatory protected namespaces cannot be removed.
- **dedup:** same key inside window, after window, concurrent calls from threads (use `concurrent.futures` with a barrier).
- **ratelimit:** bucket empties, refills with a fake clock.
- **worker:** each rejection reason; per-pod lock prevents overlap (two incidents, the second waits).
- **label:** patch body, idempotence, dry-run sends nothing.
- **isolate:** NP created on 404, 409 treated as success, detach annotation content, JSON patch includes UID test, residual check for empty selector, `matchLabels`, each `matchExpressions` operator.
- **evidence:** layout, manifest format matches `sha256sum -c`, truncation flags, previous-log 400 handled, atomic rename (no final dir on failure), size budget.
- **terminate:** skipped without evidence, UID precondition present, 404 and 409 handling.
- **notify:** mentions disabled, backtick escaping, length cap, secret not in any log record.
- **api:** 401/413/422/503/202 paths using `httpx.AsyncClient` with `ASGITransport`.

## 3. E2E on kind

- Cluster: kind, node image pinned by digest in `infra/versions.env` (its Kubernetes minor matches the lab). The default CNI (kindnet) is kept: rather than always installing Calico, V-09 is resolved at test time — the isolate test probes reachability and **skips** the traffic assertion when the CNI does not enforce NetworkPolicy (object-level isolation is still asserted; traffic isolation is proven in the lab, TC-ISO/S3-08). `infra/kind/setup.sh` is the single bring-up path shared by the CI `e2e` job (helm/kind-action creates the cluster) and `make e2e` (`kind create` locally).
- Setup (`infra/kind/`): `docker build` the responder image and `kind load` it, pre-create the `kestrel` namespace and the webhook-token/Discord Secrets, then `helm upgrade --install` with `values-e2e.yaml` (`targetNamespaces=[e2e-target]`, `networkPolicy.enabled=false`, StorageClass `standard`) and the `dryRun:false` policy via `--set-file policy=` (a new optional chart value). Fixtures: the target and monitoring Deployments, the e2e-client pod, and `http-echo` as the fake Discord endpoint.
- Target: a busybox Deployment in `e2e-target` serving on TCP 8080 (so the isolate traffic probe has a real listener), plus a Deployment in `monitoring` for the protected-namespace test.
- Payloads: JSON fixtures shaped like Falcosidekick output, with `container.id` filled from the live pod's `containerStatuses` at test time.

| Test | Asserts |
|---|---|
| e2e-label | Flag label and annotations on the pod. |
| e2e-isolate | `kestrel-quarantine` NP exists with empty ingress/egress; pod labels detached; ReplicaSet created a replacement; traffic from a client pod to the isolated pod IP fails (if CNI enforces). |
| e2e-evidence | Files exist on the PVC (read via a reader pod), `sha256sum -c` passes, digest equals the pod annotation and the Event message. |
| e2e-terminate | Pod gone; Event `KestrelTerminated` present; evidence directory exists with earlier mtime than the delete. |
| e2e-dry-run | Snapshot `resourceVersion` of all pods and NPs in `e2e-target`; send each scenario payload; snapshot again; identical. No evidence files. |
| e2e-protected | Event naming the `monitoring` pod produces no change there and an audit line with `protected_namespace`. |
| e2e-auth | 401 without token, 413 oversize. |

Test runner: `pytest` with a `kubernetes` client fixture using the kind kubeconfig, marked `@pytest.mark.e2e` and excluded from the default run.

## 4. MTTR benchmark (lab host)

### Method

1. Responder live (`dryRun: false`), one scenario at a time, cluster otherwise idle.
2. Each run: attack script records `attack_start_ns`; responder audit records give `event.time`, `received`, and per-action `finished`.
3. Repetitions: at least 20 per scenario. Each run restarts the target pod so it is a fresh dedup key, and a `SETTLE_SECONDS` delay lets Falco attach to the new container before the attack (without it ~50% of detections are missed).
4. `benchmark/run-benchmark.sh` automates this: it records the environment, captures the responder audit stream, loops scenarios × runs, then `benchmark/parse-audit.py` joins runs to incidents by pod name into `benchmark/results/mttr-<ts>.jsonl` (one row per incident, carrying per-action latencies). Commit the dataset and `env-<ts>.json` with `git add -f`; see `benchmark/README.md`.
5. `notebooks/mttr-benchmark.ipynb` computes p50/p95 per scenario from that dataset for: pipeline latency, time to containment (`isolate`), time to termination (`terminate`), and full response. Percentiles are computed from the raw per-incident values, not from histogram buckets, because bucket interpolation rounds the result. `notify` (Discord round-trip) is reported separately so it does not inflate the containment/termination figures.
6. Record environment with the results: lab host type (WSL2 or VM), vCPU/RAM limits, kernel, k3s version, Falco version, responder image digest.

### Clock caveat

All timestamps come from the same node clock (single-node lab). On multi-node clusters, Falco's event time and the responder's clock would need NTP alignment before these numbers mean anything.

### Measured results

**[REAL DATA] 2026-12-05.** 120 incidents, 20 per scenario, 100% detection, live policy
(`infra/lab/policy-live.yaml`, `dryRun: false`). Lab: WSL2 on Windows 11, k3s `v1.37.2+k3s1`,
containerd `2.3.7-k3s1`, 4 vCPU / 6 GB cap, Falco `0.45.2`. Seconds; `n/a` = the scenario's policy
has no such action. The notebook (S5-06) reproduces this from `benchmark/results/mttr-*.jsonl`.

| # | Scenario (Falco rule) | n | Pipeline p50 / p95 | Containment (isolate) p50 / p95 | Termination (terminate) p50 / p95 |
|---|---|---|---|---|---|
| 1 | Terminal shell in container | 20 | 0.006 / 0.007 | n/a | n/a |
| 2 | Read sensitive file untrusted | 20 | 0.004 / 0.005 | 0.033 / 0.038 | n/a |
| 3 | Redirect STDOUT/STDIN to network | 20 | 0.006 / 0.008 | 0.037 / 0.135 | 0.095 / 0.178 |
| 4 | Drop and execute new binary | 20 | 0.004 / 0.006 | 0.033 / 0.134 | 0.109 / 0.187 |
| 5 | Contact K8S API server | 20 | 0.004 / 0.005 | 0.034 / 0.042 | n/a |
| 6 | Outbound to mining-pool port | 20 | 0.003 / 0.005 | 0.029 / 0.125 | 0.097 / 0.187 |

Targets met with margin: p95 containment ≤ 0.135 s (target < 5 s), p95 pipeline ≤ 0.008 s (target
< 1 s). Full response p95 reaches 2.77 s (scenario 5) only because `notify`'s Discord round-trip
dominates its tail — the enforcement actions themselves complete in tens to low hundreds of ms.

## 5. CI pipeline (GitHub Actions)

Workflow `ci.yml` on pull requests and pushes to `main`. Default `permissions: contents: read` at workflow level; jobs raise only what they need. Every `uses:` is pinned to a full commit SHA with the version in a trailing comment; Dependabot (or Renovate) keeps the SHAs current.

| Job | Steps | Extra permissions |
|---|---|---|
| `lint` | `uv sync --locked`, `ruff check`, `ruff format --check` | none |
| `typecheck` | `mypy --strict src tests` | none |
| `test` | `pytest -m "not e2e" --cov`, upload coverage report as artifact | none |
| `sast` | `bandit -c pyproject.toml -r src` | none |
| `deps` | `uv export --frozen --no-dev --no-emit-project --format requirements-txt` to a file, then `pip-audit --requirement <file> --disable-pip` (audits the runtime closure only; `--no-emit-project` drops the unpublished `kestrel` package, `--disable-pip` reads the pinned, hashed export directly) | none |
| `manifests` | `helm lint deploy/kestrel`; render both the default and e2e values and validate with `kubeconform -strict` (pinned image); validate the custom Falco rules with `falco --validate` against the base rules in the pinned `falcosecurity/falco:0.45.2` image; `shellcheck -x --severity=warning attacks/*.sh infra/kind/*.sh` (warning severity: real bugs fail, intentional info-level patterns like SC2086/SC1091 are allowed) | none |
| `image` (build + scan + sbom) | `docker build` the responder image once, then Trivy scan it (`--severity CRITICAL --exit-code 1`, plus a report-only `--severity HIGH` pass) and generate an SPDX-JSON SBOM with Syft (uploaded as an artifact, `if: always()`). One job because there is no registry here; the image stays in the local daemon. Waive unfixable CVEs in a repo-root `.trivyignore`. | none (no SARIF upload) |
| `e2e` | kind cluster, install chart, `pytest -m e2e` | none |
| `publish` (main only, `needs` all above) | `docker/build-push-action` pushes to `ghcr.io/hamasfaa/kestrel-responder` (tags `latest` and the commit SHA); then keyless Cosign (GitHub OIDC) signs the **digest** and attests an SPDX-JSON SBOM of it (`cosign sign` / `cosign attest --type spdxjson`). | `packages: write`, `id-token: write` |

Release workflow (tags `v*`): same as `publish` plus a GitHub Release with the SBOM and the Helm chart package.

Verifying a published image (keyless, GitHub OIDC). `cosign verify` resolves the tag to the digest it
signed, so verifying `:latest` (or a commit-SHA tag) checks the signature on the current digest; pin
`IMAGE@sha256:...` from the publish log or `docker buildx imagetools inspect` for a fixed reference.
Verify both the signature and the SBOM attestation:

```bash
IMAGE=ghcr.io/hamasfaa/kestrel-responder:latest
IDENTITY='https://github.com/hamasfaa/kestrel/.github/workflows/.+'
ISSUER=https://token.actions.githubusercontent.com

cosign verify "$IMAGE" \
  --certificate-identity-regexp "$IDENTITY" --certificate-oidc-issuer "$ISSUER"

cosign verify-attestation "$IMAGE" --type spdxjson \
  --certificate-identity-regexp "$IDENTITY" --certificate-oidc-issuer "$ISSUER"
```

## 6. Local developer loop

```bash
cd responder
uv sync
uv run ruff check . && uv run ruff format --check .
uv run mypy --strict src tests
uv run pytest -m "not e2e"
```

A `Makefile` at the repo root wraps these plus `make e2e` (kind) and `make lab-up` (lab host).
