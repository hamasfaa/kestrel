#!/usr/bin/env python3
"""Turn a captured responder audit stream into a per-incident MTTR dataset (S5-05).

Reads the JSON log lines written by the responder (obs/logging.py) and the run manifest written by
run-benchmark.sh, then joins them by target pod name (each benchmark run uses a fresh pod, so the
pod name identifies the run). One output row per incident:

    {scenario, run, incident_id, rule, priority, pod, actions, result,
     detection_to_response_s, pipeline_s, event_time,
     action_latencies, containment_s, termination_s}

Latencies are the responder's own measurement (action finished - Falco event time). action_latencies
maps each action to its detection_to_response_s, so the notebook (S5-06) can report the PRD metrics
separately: time to containment = the `isolate` action, time to termination = the `terminate` action
(product-requirements.md section 9). detection_to_response_s is the max over all the incident's
actions (the full response completes at its last action) -- note this includes `notify`, whose
Discord round-trip can dominate; the per-action map lets the notebook exclude it. The MTTR notebook
reads this file and computes p50/p95 per rule.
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
    # inc_id -> {action: max detection_to_response_s for that action}
    action_lat: dict[str, dict[str, float]] = defaultdict(dict)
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
        action = rec.get("action", "?")
        actions[inc_id].append(action)
        if d2r > action_lat[inc_id].get(action, float("-inf")):
            action_lat[inc_id][action] = d2r
        prev = by_incident.get(inc_id)
        if prev is None or d2r > prev["latency"]["detection_to_response_s"]:
            by_incident[inc_id] = rec
    for inc_id, rec in by_incident.items():
        rec["_actions"] = sorted(set(actions[inc_id]))
        rec["_action_latencies"] = dict(action_lat[inc_id])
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
        action_latencies = rec.get("_action_latencies", {})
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
                "action_latencies": action_latencies,
                "containment_s": action_latencies.get("isolate"),
                "termination_s": action_latencies.get("terminate"),
            }
        )
    rows.sort(key=lambda r: (r["scenario"], r["run"]))
    return rows


def _print_table(title: str, rows: list[dict[str, Any]], key: str) -> None:
    by_rule: dict[str, list[float]] = defaultdict(list)
    for r in rows:
        v = r.get(key)
        if v is not None:
            by_rule[r["rule"] or "?"].append(v)
    if not by_rule:
        return
    print(f"\n{title}")
    print(f"{'rule':40s} {'n':>3s} {'p50 s':>8s} {'p95 s':>8s} {'max s':>8s}")
    for rule, xs in sorted(by_rule.items()):
        xs_sorted = sorted(xs)
        p50 = statistics.median(xs_sorted)
        p95 = xs_sorted[min(len(xs_sorted) - 1, int(round(0.95 * (len(xs_sorted) - 1))))]
        print(f"{rule[:40]:40s} {len(xs):3d} {p50:8.3f} {p95:8.3f} {max(xs):8.3f}")


def summarize(rows: list[dict[str, Any]]) -> None:
    print(f"\nIncidents: {len(rows)}")
    # Full response includes `notify` (Discord round-trip) and can be dominated by it; the containment
    # and termination tables are the PRD's time-to-containment / time-to-termination (G5).
    _print_table("Full response (detection -> last action, incl. notify)", rows, "detection_to_response_s")
    _print_table("Time to containment (isolate)", rows, "containment_s")
    _print_table("Time to termination (terminate)", rows, "termination_s")
    _print_table("Pipeline latency (queue wait)", rows, "pipeline_s")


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
