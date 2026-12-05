# Notebooks

## `mttr-benchmark.ipynb` (S5-06)

Computes p50/p95 **mean time to respond** per attack scenario from the benchmark dataset
(`benchmark/results/mttr-*.jsonl` + `env-*.json`) produced by `benchmark/run-benchmark.sh` (S5-05).
It reports pipeline latency, time to containment (`isolate`), time to termination (`terminate`) and
full response separately, and checks the G5 targets. See `benchmark/README.md` for how the dataset is
measured and `docs/testing-and-ci.md` section 4 for the method.

### Run

Needs `pandas` and `matplotlib`. From the repo root, with no project env to install (uv fetches the
dependencies ephemerally):

```bash
uv run --with pandas --with matplotlib --with jupyterlab jupyter lab notebooks/mttr-benchmark.ipynb
```

The notebook picks up the newest `mttr-*.jsonl` / `env-*.json` in `benchmark/results/` automatically.
Percentiles are nearest-rank on the raw per-incident values (matching `benchmark/parse-audit.py`), not
interpolated from histogram buckets.
