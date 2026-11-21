# attacks

> **LAB ONLY.** Every script here runs inside the lab cluster: it drives the `attacker` pod against the `vuln-app` target. No script touches a public IP, the host, or anything outside the cluster.

Each scenario records a start time, performs the attack, and waits for the matching Falco alert (Sprint 1). Once the responder exists (Sprint 3) the same scripts also wait for the Kestrel Event and feed the MTTR benchmark.

## Prerequisites

- The lab is up: Falco, `vuln-app` and `attacker` are running ([../docs/lab-setup.md](../docs/lab-setup.md)).
- `kubectl` on PATH, pointing at the lab cluster.
- A bash shell. On Windows, Git Bash works; `kubectl` is called as a normal command.

## Run

```bash
make attack-2          # one scenario
make attack-all        # all six, with a summary
# or directly:
bash attacks/attack-2.sh
```

| # | Scenario | MITRE | Detection rule | Script |
|---|---|---|---|---|
| 1 | Interactive shell in container | T1609 | Terminal shell in container | `attack-1.sh` |
| 2 | Read /etc/shadow via injection | T1003.008 | Read sensitive file untrusted | `attack-2.sh` |
| 3 | Reverse shell to attacker | T1059 | Redirect STDOUT/STDIN to Network Connection in Container | `attack-3.sh` |
| 4 | Drop and execute a binary | T1105 | Drop and execute new binary in container | `attack-4.sh` |
| 5 | Kubernetes API recon with SA token | T1613 / T1552.007 | Contact K8S API Server From Container | `attack-5.sh` |
| 6 | Outbound to mining pool port | T1496 | Kestrel Outbound Connection to Mining Pool Port (custom, S1-08) | `attack-6.sh` |

## Notes

- Scenario 1 uses the Kubernetes exec API directly (that is the technique), so it is the only one not launched through command injection.
- Scenario 6 depends on the custom Falco rule added in S1-08. Before that rule is installed it reports "not detected", which is expected.
- Detection is read from Falco's JSON logs (`kubectl -n falco logs ds/falco`). Override namespaces, ports or the wait timeout with the environment variables documented at the top of `lib.sh`.
