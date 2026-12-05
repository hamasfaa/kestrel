# MTTR benchmark (S5-05)

LAB ONLY. Measures how fast the Kestrel responder reacts, under load, by running each attack scenario
many times and recording the responder's own per-incident response latency. The dataset feeds the
MTTR notebook (S5-06).

## What it measures

Each action the responder takes emits a JSON **audit** line (`responder/src/kestrel/obs/audit.py`)
carrying `latency.detection_to_response_s` — the seconds from the Falco event time to that action
finishing, on the responder's own clock. An incident's response completes at its **last** action, so
per incident the benchmark keeps the maximum `detection_to_response_s`. This is the MTTR sample.

`pipeline_s` (queue wait: received − event time) is recorded alongside for context.

## Why a fresh pod per run

The responder keeps **one incident per `(rule, namespace, pod)` within a 60 s dedup window**
(FR-SAF-01). Repeating the same attack on the same pod inside that window is dropped as a duplicate,
so it would never produce a second sample. The harness runs `kubectl rollout restart
deploy/vulnerable-app` before every run, giving each run a new pod name — a distinct dedup key, and a
fresh victim per incident (the realistic case). The run manifest records the pod name, which is how
the parser joins each audit record back to its run.

## Prerequisites

- The full lab is up (responder, Falco + Falcosidekick, vulnerable-app, attacker) — see
  [../docs/lab-setup.md](../docs/lab-setup.md).
- The policy runs with **`defaults.dryRun: false`**, or the responder only *decides* and never acts,
  so the latency is detection→decision, not detection→enforcement. The shipped policy
  (`deploy/kestrel/policy.yaml`) is `dryRun: true`; install the live lab policy for the run:
  `helm upgrade kestrel deploy/kestrel -n kestrel --reuse-values --set-file policy=infra/lab/policy-live.yaml`
  then `kubectl -n kestrel rollout restart deploy/kestrel-responder`. If a prior direct edit left the
  policy ConfigMap owned by another field manager, Helm's apply fails with a `.data.policy.yaml`
  conflict; take ownership with server-side apply instead:
  `kubectl -n kestrel create configmap kestrel-responder-policy --from-file=policy.yaml=infra/lab/policy-live.yaml --dry-run=client -o yaml | kubectl -n kestrel apply --server-side --force-conflicts -f -`.
  Revert to the shipped policy afterwards. `run-benchmark.sh` reads the live policy ConfigMap
  (`kestrel-responder-policy`) and records `policy_default_dry_run` in the env file; the per-incident
  audit records also carry each action's `dry_run`.
- `kubectl` on PATH pointing at the lab cluster; `python` 3 on PATH; Git Bash (the scripts are bash).

## Run

```bash
# defaults: 20 runs per scenario, scenarios 1..6, 45 s wait per run
RUNS=20 ./benchmark/run-benchmark.sh
```

Useful overrides: `SCENARIOS="1 3 6"`, `WAIT_SECONDS=60`, `RUNS=25`. Expect roughly
`RUNS × scenarios × (restart + attack + wait)` of wall-clock time; 20 × 6 is on the order of an hour.

## Output (in `benchmark/results/`, timestamped)

| File | Contents |
|---|---|
| `env-<ts>.json` | environment: node, k8s version, runtime, pinned chart versions, start-of-run `kubectl top nodes`, `policy_default_dry_run`, parameters |
| `runs-<ts>.jsonl` | one line per run: scenario, run, pod, start time, attack exit code |
| `audit-<ts>.log` | raw responder log captured during the run (JSON lines) |
| `mttr-<ts>.jsonl` | **the dataset**: one row per incident with `scenario`, `run`, `rule`, `actions`, `result`, `detection_to_response_s`, `pipeline_s` |

The script also prints a per-rule p50/p95/max summary at the end. The notebook (S5-06) recomputes
these from `mttr-<ts>.jsonl`.

## Committing results

Raw logs and generated datasets are git-ignored (see `results/.gitignore`). To keep a run for S5-06,
commit the specific dataset and its environment file by name, e.g.
`git add -f benchmark/results/mttr-<ts>.jsonl benchmark/results/env-<ts>.json`.
