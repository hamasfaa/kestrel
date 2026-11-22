# Runbook: Handling a Kestrel Incident

Version 0.2. Sections 2 and 3 were walked against the live responder on 2026-11-22 (k3s v1.37.2) and their commands corrected; the remaining sections are re-run and corrected against the real implementation before v1.0.

Audience: SOC analyst on call. Assumes `kubectl` access to the lab cluster with read rights on `vuln-app` and `kestrel`.

## 1. You received a Kestrel summary in Discord

The summary contains: incident ID, Falco rule, priority, namespace/pod, each action with its result, the evidence manifest digest, and whether it was a dry run.

1. Note the **incident ID** (`inc-...`) and **manifest digest**. Copy both into the ticket. The Discord copy of the digest is your independent reference for integrity checks later.
2. Check results. Any `failed` or `partial` needs action from you (section 6).
3. Do not restart or delete the pod yourself until evidence is confirmed (section 3).

## 2. Find the incident in the cluster

```bash
NS=vuln-app
INC=inc-20261121T041502Z-3f9a1c2e

# Kestrel Events in the namespace
kubectl -n "$NS" get events --field-selector reportingComponent=kestrel-responder --sort-by=.lastTimestamp
# Pods flagged or quarantined
kubectl -n "$NS" get pods -l kestrel.io/flagged=true -L kestrel.io/quarantine
kubectl -n "$NS" get pods -l kestrel.io/quarantine=true -o yaml | grep -A6 'annotations:'
# Audit trail for this incident
kubectl -n kestrel logs deploy/kestrel-responder | jq -c "select(.log_type==\"audit\" and .incident_id==\"$INC\")"
```

[REAL DATA] 2026-11-22: `reportingComponent=kestrel-responder` is a supported field selector on k3s v1.37.2 and returns the Kestrel Events (`KestrelFlagged`, `KestrelEvidenceCollected`, and the others). The flagged-pod selector (`-l kestrel.io/flagged=true`) also works. If a future cluster rejects the field selector, fall back to `--field-selector reason=KestrelIsolated` (and the other reasons).

## 3. Read and verify evidence

The PVC is ReadWriteOnce, which allows several pods on the same node. Start a read-only reader pod:

```bash
kubectl -n kestrel apply -f deploy/tools/evidence-reader.yaml   # mounts the PVC readOnly
kubectl -n kestrel exec -it evidence-reader -- sh
```

Inside the reader:

```sh
cd /evidence/vuln-app/<pod>/<incident-id>
ls -la                       # MANIFEST.sha256 collection.json falco-event.json events.json pod.json logs/
cat collection.json          # what was collected, what was truncated, errors
sha256sum -c MANIFEST.sha256 # every line must say OK
sha256sum MANIFEST.sha256    # must equal the digest from Discord and the pod annotation
```

[REAL DATA] 2026-11-22: a live collection produced `MANIFEST.sha256`, `collection.json`, `falco-event.json`, `events.json`, `pod.json` and `logs/` (`app.log`, `app.previous.log`); `sha256sum -c` reported `OK` on every line and `sha256sum MANIFEST.sha256` matched the digest in the responder's audit record. Files are mode `0440` owned by uid/gid `65532`, which is why the reader runs as that user.

If any check fails, treat the evidence as tampered: stop, preserve the volume, escalate.

Copy evidence off the cluster for analysis:

```bash
kubectl -n kestrel cp evidence-reader:/evidence/vuln-app/<pod>/<incident-id> ./case-<incident-id>
cd case-<incident-id> && sha256sum -c MANIFEST.sha256
```

Remove the reader pod when done: `kubectl -n kestrel delete pod evidence-reader`.

## 4. Decide: true positive or false positive

Look at `falco-event.json` (`proc.cmdline`, parent process, user), container logs around the event time, and `events.json`.

| Signal | Leans toward |
|---|---|
| Shell spawned by the web server process | True positive (injection) |
| `kubectl exec` by a named admin during a change window | Possible false positive |
| Outbound connection to an in-cluster or known-bad destination | True positive |
| Binary in `/tmp` not in the image | True positive |

## 5. True positive: next steps

1. If the pod still exists (isolated, not terminated), keep it isolated until analysis is complete, then delete it:
   ```bash
   kubectl -n "$NS" delete pod <pod>
   ```
   An isolated pod is already detached from its ReplicaSet, so this does not create another replica.
2. Fix the root cause. Termination removes the foothold, not the vulnerability: the ReplicaSet's replacement runs the same image.
3. For scenario 5 (API recon): set `automountServiceAccountToken: false` on the workload, review what the ServiceAccount could read, rotate anything it could reach.

## 6. Failed or partial actions

| Result | Meaning | What to do |
|---|---|---|
| `isolate: partial` | Another NetworkPolicy still allows traffic to the pod. The policy name is in the Event and Discord message. | Decide whether to delete the pod now. Review the named policy; consider narrowing its `podSelector`. |
| `collect_evidence: failed` | No evidence, so `terminate` was skipped on purpose. | Collect manually (`kubectl get pod -o json`, `kubectl logs`, `kubectl logs --previous`), hash the files, then delete the pod if needed. |
| `terminate: skipped (pod_replaced)` | The pod name now belongs to a different pod. | Nothing was deleted. Verify the new pod is clean. |
| `notify: failed` | You are reading this from another source. | Check responder egress and Discord status. |
| `rate_limited` | Too many incidents at once; only audited. | Treat as an active incident: review audit lines and act manually. |

## 7. False positive: release from quarantine

Releasing a detached pod brings back its original labels, which re-attaches it to the ReplicaSet. The ReplicaSet then has one pod too many and deletes one (possibly the released one). In most cases the simpler and safer option is to **delete the isolated pod** and keep the clean replacement.

If the specific pod must be kept:

```bash
POD=<pod>
# 1. Read original labels saved by Kestrel
kubectl -n "$NS" get pod "$POD" -o jsonpath='{.metadata.annotations.kestrel\.io/original-labels}'
# 2. Restore them (example) and remove quarantine and flag labels
kubectl -n "$NS" label pod "$POD" app.kubernetes.io/name=vulnerable-app kestrel.io/quarantine- kestrel.io/flagged-
# 3. Record the release
kubectl -n "$NS" annotate pod "$POD" kestrel.io/released-by="<analyst>" kestrel.io/released-at="$(date -u +%FT%TZ)"
```

The `kestrel-quarantine` NetworkPolicy stays in the namespace. It selects nothing once no pod carries the quarantine label.

After a false positive, tune the policy (narrow the match or lower the response tier for that rule), roll it out in dry-run first.

## 8. Emergency stop

If the responder is taking wrong actions:

```bash
# Fastest: stop it
kubectl -n kestrel scale deploy/kestrel-responder --replicas=0
# Or: force dry-run without editing policy
kubectl -n kestrel set env deploy/kestrel-responder KESTREL_FORCE_DRY_RUN=true
```

Both are reversible. Falco and Falcosidekick keep alerting while the responder is stopped.

## 9. Evidence retention

v1 has no automatic retention. Monthly, or when readiness reports low disk, archive closed cases off-cluster and remove them from the PVC, logging who removed what in the ticket.
