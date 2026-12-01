# ADR-0003: k3s for the lab, kind for CI

- Status: Accepted
- Date: 2026-11-21
- Related: G6, NFR-QUA-03, NFR-RES-01

## Context

The lab needs real syscall detection (Falco with the modern eBPF driver), enforced NetworkPolicy, and must fit a 4 vCPU / 8 GB VM. CI needs a disposable cluster that starts quickly on a GitHub-hosted runner.

## Options

1. **k3s everywhere.** Same distribution in lab and CI. k3s in a runner is possible but slower to set up and less common in CI examples.
2. **kind everywhere.** Fast in CI. In the lab, kind nodes are containers, which complicates Falco (it watches the host kernel and sees kind's node containers as containers), and NetworkPolicy enforcement depends on kind's CNI.
3. **k3s for the lab, kind for CI.** Lab gets a real node with kube-router enforcing NetworkPolicy out of the box and a light footprint (Traefik disabled). CI gets fast, standard ephemeral clusters. Falco does not run in CI; e2e uses synthetic payloads.

## Decision

Option 3.

## Consequences

- Behavior that depends on the CNI (isolation of established connections, DNAT ordering for API server egress) is verified only in the lab. CI verifies Kubernetes objects and, when kindnet enforces policy, basic traffic blocking: V-09 is resolved at test time (the isolate e2e test probes reachability and skips the traffic assertion when the CNI does not enforce NetworkPolicy, S4-03) rather than by always installing Calico.
- Two sets of cluster setup: `infra/k3s/` (lab) and `infra/kind/` (CI e2e, with the pytest suite in `responder/tests/e2e/`).
- Falco detection is tested only in the lab scenario runs. Running Falco in CI is optional and marked as such.
- The README states this split so a reader knows which claims came from which environment.
