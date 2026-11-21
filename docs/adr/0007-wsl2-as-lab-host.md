# ADR-0007: WSL2 as the lab host

- Status: Accepted (2026-11-21, owner approval after [spike 0001](../spikes/0001-wsl2-lab-host.md))
- Date: 2026-11-21
- Related: G6, NFR-RES-01, D-01, D-13, R-15, R-16, R-17, R-19, ADR-0003

## Context

The brief places the lab in an Ubuntu 24.04 VM (4 vCPU, 8 GB). The project laptop runs Windows 11 Home with 15.7 GB RAM and 32.8 GB free on its only drive. A full VM reserves 8 GB of RAM and a large virtual disk on an already tight drive. The laptop already has an unused WSL2 Ubuntu distro.

Falco's modern eBPF driver needs a kernel with BTF; k3s needs systemd and netfilter modules for kube-router. Spike 0001 checked all of these on the WSL2 kernel and ran detection and NetworkPolicy tests.

## Options

1. **Full VM (VMware Workstation), as in the brief.** Strong isolation from Windows, snapshots, closest to what readers expect. Costs a fixed 8 GB of RAM while running and a large disk file on C:.
2. **Lighter VM** (2 vCPU / 4 to 5 GB, enlarged for benchmarks). Same isolation, smaller footprint, still a separate disk.
3. **WSL2 Ubuntu.** No separate VM; memory is capped by `.wslconfig` and returned to Windows when idle; already installed. Weaker isolation by default (interop, `C:` automount), kernel maintained by Microsoft, NAT address may change across Windows reboots.

## Decision

Option 3. The lab runs on the existing WSL2 Ubuntu distro with `.wslconfig` limits (`memory=6GB`, `processors=4`, `swap=4GB`). The memory limit is raised to 8 GB for the Sprint 5 benchmark if needed, so the 8 GB budget in NFR-RES-01 still applies.

An Ubuntu 24.04 VM remains a supported alternative: the k3s, Falco and Kestrel install steps are the same on any Linux host with a BTF-enabled kernel.

## Consequences

- **Hardening before attacks.** Before the first attack scenario in Sprint 1, `/etc/wsl.conf` in the lab distro disables interop (`[interop] enabled=false`, `appendWindowsPath=false`) and automount (`[automount] enabled=false`), so a container escape in the lab cannot run Windows binaries or read the Windows drive. Daily workflow then runs `kubectl` and `helm` inside WSL with the repo cloned there, or from Windows against the WSL API endpoint; decided in Sprint 1 (R-19).
- **Workflow after hardening (S1-00, 2026-11-21): option A.** The repo, IDE, `kubectl` and `helm` stay on Windows; WSL only runs the cluster. Observed after disabling interop: `127.0.0.1:6443` from Windows is refused while the WSL IP (`172.24.14.172:6443`) works, so the Windows kubeconfig points at the WSL IP (`kubectl config set-cluster default --server=https://<wsl-ip>:6443`); the k3s serving certificate already includes that IP. The distro stops when no WSL session is open, which stops k3s, so a WSL terminal stays open while the lab is in use.
- **Benchmark environment.** MTTR results state "WSL2 on Windows 11" plus kernel, limits and versions. Numbers are not comparable to a bare-metal or VM lab without saying so.
- **Reproducibility.** The README documents both paths: WSL2 (`.wslconfig`, distro, then the k3s install steps) and a plain Ubuntu VM (k3s install steps only). Install steps follow the official k3s docs; the repo holds only the pinned version and `infra/k3s/config.yaml`.
- **Known differences** from a VM, recorded in spike 0001: Falco logs a BPF-iterator fallback; NetworkPolicy rejects with "connection refused"; the distro has no host `iptables`, and it must not be installed.
- **Open risk R-17:** node IP change after a Windows reboot. Recovery: restart k3s; worst case uninstall and reinstall k3s with the pinned version, since all lab state is rebuilt from the repo.
- The brief's statement "VM Ubuntu 24.04" is superseded for this project's lab by this ADR; the README explains the deviation.
