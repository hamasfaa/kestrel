# Falco alert fixtures

Real Falco alert JSON captured from the lab on 2026-11-21 (Falco 0.45.2), one per scenario. These are the payloads the responder parses: Falcosidekick forwards the Falco event unchanged over its webhook output, adding a top-level `uuid` field (the responder's model uses `extra="allow"`, so that extra field is accepted).

| File | Rule | Priority |
|---|---|---|
| `01-terminal-shell.json` | Terminal shell in container | Notice |
| `02-sensitive-file.json` | Read sensitive file untrusted | Warning |
| `03-reverse-shell.json` | Redirect STDOUT/STDIN to Network Connection in Container | Notice |
| `04-drop-execute.json` | Drop and execute new binary in container | Critical |
| `05-api-recon.json` | Contact K8S API Server From Container | Notice |
| `06-mining-pool.json` | Kestrel Outbound Connection to Mining Pool Port (custom) | Critical |

Each carries `k8s.ns.name`, `k8s.pod.name` and `container.id` in `output_fields`, and a `time` with nanosecond precision. Used by the responder's unit tests (S2) for parsing, policy matching and latency math. Regenerate with the capture step in the S1-10 notes if the schema changes.
