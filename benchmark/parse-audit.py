#!/usr/bin/env python3
"""Turn a captured responder audit stream into a per-incident MTTR dataset (S5-05).

Reads the JSON log lines written by the responder (obs/logging.py) and the run manifest written by
run-benchmark.sh, then joins them by target pod name (each benchmark run uses a fresh pod, so the
pod name identifies the run). One output row per incident:

    {scenario, run, incident_id, rule, priority, pod, actions, result,
     detection_to_response_s, pipeline_s, event_time}

detection_to_response_s is the responder's own measurement (action finished - Falco event time); an
incident's response completes at its last action, so the max over the incident's actions is taken.
The MTTR notebook (S5-06) reads this file and computes p50/p95 per rule.
"""

from __future__ import annotations

import argparse
import json
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any


def load_runs(path: Path) -> dict[str, dict[str, Any]]:
    """Map pod name -> run record ({scenario, run, pod, start_ns, attack_rc})."""
    by_pod: dict[str, dict[str, Any]] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        by_pod[rec["pod"]] = rec
    return by_pod


def load_audit(path: Path) -> dict[str, dict[str, Any]]:
    """Collapse audit lines to one record per incident (the action with the max response latency)."""
    by_incident: dict[str, dict[str, Any]] = {}
    actions: dict[str, list[str]] = defaultdict(list)
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if rec.get("log_type") != "audit":
            continue
        latency = rec.get("latency") or {}
        d2r = latency.get("detection_to_response_s")
        inc_id = rec.get("incident_id")
        if inc_id is None or d2r is None:
            continue
        actions[inc_id].append(rec.get("action", "?"))
        prev = by_incident.get(inc_id)
        if prev is None or d2r > prev["latency"]["detection_to_response_s"]:
            by_incident[inc_id] = rec
    for inc_id, rec in by_incident.items():
        rec["_actions"] = sorted(set(actions[inc_id]))
    return by_incident


def build_rows(
    runs_by_pod: dict[str, dict[str, Any]], incidents: dict[str, dict[str, Any]]
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for inc_id, rec in incidents.items():
        target = rec.get("target") or {}
        pod = target.get("pod", "")
        run = runs_by_pod.get(pod)
        if run is None:
            continue  # an incident not produced by this benchmark
        event = rec.get("event") or {}
        latency = rec["latency"]
        rows.append(
            {
                "scenario": run["scenario"],
                "run": run["run"],
                "incident_id": inc_id,
                "rule": event.get("rule"),
                "priority": event.get("priority"),
                "source": event.get("source"),
                "pod": pod,
                "namespace": target.get("namespace"),
                "actions": rec.get("_actions", []),
                "result": rec.get("result"),
                "dry_run": rec.get("dry_run"),
                "detection_to_response_s": latency["detection_to_response_s"],
                "pipeline_s": latency.get("pipeline_s"),
                "event_time": event.get("time"),
            }
        )
    rows.sort(key=lambda r: (r["scenario"], r["run"]))
    return rows


def summarize(rows: list[dict[str, Any]]) -> None:
    by_rule: dict[str, list[float]] = defaultdict(list)
    for r in rows:
        by_rule[r["rule"] or "?"].append(r["detection_to_response_s"])
    print(f"\nIncidents: {len(rows)}")
    print(f"{'rule':40s} {'n':>3s} {'p50 s':>8s} {'p95 s':>8s} {'max s':>8s}")
    for rule, xs in sorted(by_rule.items()):
        xs_sorted = sorted(xs)
        p50 = statistics.median(xs_sorted)
        p95 = xs_sorted[min(len(xs_sorted) - 1, int(round(0.95 * (len(xs_sorted) - 1))))]
        print(f"{rule[:40]:40s} {len(xs):3d} {p50:8.3f} {p95:8.3f} {max(xs):8.3f}")


def main() -> None:
    ap = argparse.ArgumentParser(description="Parse responder audit logs into an MTTR dataset.")
    ap.add_argument("--audit", required=True, type=Path, help="captured responder log file")
    ap.add_argument("--runs", required=True, type=Path, help="run manifest JSONL from the harness")
    ap.add_argument("--out", required=True, type=Path, help="output dataset JSONL")
    args = ap.parse_args()

    runs_by_pod = load_runs(args.runs)
    incidents = load_audit(args.audit)
    rows = build_rows(runs_by_pod, incidents)

    with args.out.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row) + "\n")

    summarize(rows)
    print(f"\nWrote {len(rows)} rows to {args.out}")


if __name__ == "__main__":
    main()
