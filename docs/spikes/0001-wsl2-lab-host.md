# Spike 0001: WSL2 as the lab host

- Date: 2026-11-21
- Time-box: 2 hours
- Outcome: **pass**, adopted in [ADR-0007](../adr/0007-wsl2-as-lab-host.md)

## Question

Can the existing WSL2 Ubuntu distro on the project laptop replace a full VM as the lab host, with Falco (modern eBPF) detecting container activity and k3s enforcing NetworkPolicy?

## Environment

| Item | Value |
|---|---|
| Host | Windows 11 Home, i5-12500H (12C/16T), 15.7 GB RAM |
| WSL | 2.5.10.0, kernel `6.6.87.2-microsoft-standard-WSL2` |
| Distro | Ubuntu 26.04.1 LTS, systemd as PID 1 |
| WSL limits (`%UserProfile%\.wslconfig`) | `memory=6GB`, `processors=4`, `swap=4GB` |
| Kernel features | `/sys/kernel/btf/vmlinux` present, `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_BPF_SYSCALL=y`, `CONFIG_BPF_JIT=y`, ipset and conntrack netfilter modules available |
| k3s | `v1.37.2+k3s1`, containerd `2.3.7-k3s1`, Traefik disabled |
| Network policy controller | kube-router `v2.11.1-k3s1` (embedded) |
| Falco | chart `falcosecurity/falco` `9.2.2`, app `0.45.2`, `driver.kind=modern_ebpf`, `tty=true` |

## Tests and results

| Test | Method | Result |
|---|---|---|
| Falco driver loads | `kubectl -n falco logs ds/falco -c falco` | `Opening 'syscall' source with modern BPF probe.` Also logged: `libpman: disabled BPF iterators (not running in the root PID namespace...)`, an informational fallback to `/proc` scanning for the initial process table. |
| A: detection with pod context | `kubectl exec -it` a shell in a busybox pod | Alert raised: `Notice A shell was spawned in a container with an attached terminal ... container_id=fa9af793a06e ... k8s_pod_name=shelltest k8s_ns_name=spike`. |
| B: NetworkPolicy enforcement | nginx pod + client; apply deny-all (Ingress+Egress) on `app=web` | Before: HTML returned. After: `wget: can't connect to remote host (10.43.170.11): Connection refused`, exit 1. |
| B control | Remove the policy, new client pod | HTML returned again. The block came from the policy. |
| C: survives WSL restart | `wsl --shutdown`, start again | Node `Ready`; Deployment-style pods and Falco back to `Running` within about 90 s; Falco reloaded the modern BPF probe. Bare pods with `restartPolicy: Never` stayed `Unknown` (expected). Node IP did not change across `wsl --shutdown`. |
| Footprint (idle) | `kubectl top` after restart | Node 970 Mi; Falco 72 Mi, CoreDNS 11 Mi, metrics-server 17 Mi. |

## Findings that affect the design

1. **Policy rejection is fast.** Blocked TCP connections fail with "connection refused" instead of timing out. Isolation tests (TC-ISO-01) treat both refused and timeout as blocked. The exact iptables/nftables rule was not captured because the host has no `iptables-save`; to be captured with k3s's bundled binaries in Sprint 3 (TC-ISO-02).
2. **Do not install the distro's `iptables` package.** k3s uses its bundled binaries here; adding host binaries could change which backend k3s uses after a restart.
3. **Text output uses underscores** (`k8s_pod_name`). The responder reads JSON `output_fields` from Falcosidekick, where keys are expected as `k8s.pod.name`. Confirm with the fixtures in S1-10.
4. **Node IP stability is only partly tested.** The IP survived `wsl --shutdown`; behavior after a Windows reboot (when the WSL NAT address usually changes) is open (R-17).
5. **Isolation from Windows is weaker than a VM.** WSL interop and automount of `C:` are on by default. They must be hardened before attack scenarios run (R-19).

## Not tested

- Rules other than *Terminal shell in container* (Sprint 1).
- Established-connection behavior under isolation (TC-ISO-02, Sprint 3).
- Memory under the full observability stack (Sprint 5).
