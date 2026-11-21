# attacker

> **LAB ONLY.** Attacker-side tooling for the Kestrel lab. It runs inside the cluster and is only ever reached from the `vuln-app` target. Nothing here is exposed outside the cluster.

This pod hosts the endpoints the attack scenarios connect back to. The exploits themselves are driven from [../../attacks/](../../attacks/) (S1-05); this image only listens.

## Listeners

| Port | Name | Role | Scenario |
|---|---|---|---|
| 9001 | revshell | Reverse shell catcher (`socat`, logs to `/var/log/attacker/revshell.log`) | 3 |
| 8000 | payload | HTTP server for `/payload/payload`, a static busybox binary | 4 |
| 3333 | pool-a | Fake mining pool (accepts and holds the connection) | 6 |
| 4444 | pool-b | Fake mining pool | 6 |

Reached from the target as `attacker.attacker.svc` on these ports. Port 9001 is used for the reverse shell (not 4444) so it does not overlap the mining-pool ports and trigger two rules at once (R-06).

## Why these choices

- **A real static binary for scenario 4.** busybox-static is a genuine ELF, so downloading it to `/tmp` and executing it trips *Drop and execute new binary in container*. It only prints usage and exits, so it is harmless.
- **No ServiceAccount token.** The attacker pod never calls the Kubernetes API, so `automountServiceAccountToken: false`.
- **The `attacker` namespace is not a Kestrel target.** The scenarios need these listeners alive while the target is contained, so Kestrel never acts in this namespace.

## Build and deploy

See [../../docs/lab-setup.md](../../docs/lab-setup.md) section 5.
