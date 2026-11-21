# vulnerable-app

> **INTENTIONALLY VULNERABLE, LAB ONLY.**
> This service exists to be attacked inside the Kestrel lab cluster. Do not deploy it anywhere else, do not expose it outside the cluster, and do not reuse its code or image as a template.

A tiny "network diagnostics" API (FastAPI) whose ping feature is vulnerable to OS command injection. It is the initial access point for the six attack scenarios in [../../docs/attack-scenarios.md](../../docs/attack-scenarios.md).

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/` | Banner and usage |
| GET | `/healthz` | Probes |
| GET | `/api/diagnostics?host=<value>` | Runs `ping -c 1 -W 2 <value>` through a shell. **Injectable.** |

Example (from a pod in the `attacker` namespace):

```bash
curl -s "http://vulnerable-app.vuln-app.svc/api/diagnostics?host=127.0.0.1;id"
```

## Deliberate weaknesses

| # | Weakness | Where | Needed for |
|---|---|---|---|
| W1 | OS command injection (CWE-78): `host` is interpolated into a `shell=True` command | `src/vulnerable_app/main.py` | Initial access for scenarios 2 to 6 |
| W2 | Runs as root (no `USER`, `runAsUser: 0`) | `Dockerfile`, `k8s/deployment.yaml` | Scenario 2 reads `/etc/shadow` |
| W3 | Writable root filesystem and no `emptyDir` on `/tmp` | `k8s/deployment.yaml` | Scenario 4: the dropped binary must sit in the overlay upper layer for *Drop and execute new binary in container* |
| W4 | Attacker-friendly tools in the image: `bash`, `curl`, `netcat-traditional` | `Dockerfile` | Scenarios 3, 4, 5 |
| W5 | ServiceAccount token mounted; the account can `get`/`list` pods in `vuln-app` | `k8s/rbac.yaml` | Scenario 5 (API recon) |
| W6 | No NetworkPolicy of its own | (absence) | Lets the attacker reach it and lets it reach the attacker; Kestrel's quarantine policy is the only restriction |

What stays safe on purpose: the Service is `ClusterIP` only, the image is never pushed to a registry (built locally and imported into k3s), and resource limits are set.

## Fixing it (what a real service should do)

- Validate `host` against a hostname/IP pattern and call `subprocess.run(["ping", "-c", "1", host])` without a shell.
- Run as a non-root user with `readOnlyRootFilesystem: true` and all capabilities dropped.
- Ship a minimal image without shells or network tools.
- Set `automountServiceAccountToken: false`.

## Build and deploy

See [../../docs/lab-setup.md](../../docs/lab-setup.md) section 4.
