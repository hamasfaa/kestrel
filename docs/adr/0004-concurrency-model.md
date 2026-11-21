# ADR-0004: Concurrency model, async intake with threaded sync Kubernetes client

- Status: Accepted (2026-11-21, owner approval, see decision log in ../risks-and-open-questions.md)
- Date: 2026-11-21
- Related: FR-ING-01, FR-ING-05, FR-SAF-01, FR-SAF-05

## Context

The webhook must answer quickly (202) and never block the event loop on Kubernetes calls. The brief suggests the official `kubernetes` client and allows `kubernetes_asyncio` with a clear reason. Workload is small: tens of incidents per minute at most, a handful of API calls each.

## Options

1. **FastAPI + `asyncio.Queue` + official sync `kubernetes` client in worker threads** (`asyncio.to_thread` or a fixed `ThreadPoolExecutor`). Pros: official, widely documented client; simple blocking code inside actions, easy to read and test; concurrency bounded by pool size. Cons: thread-safety must be handled explicitly (dedup map, per-pod locks); one `ApiClient` shared across threads must be safe for concurrent use (the client uses a urllib3 pool, generally safe; `VERIFY` and otherwise use one client per worker thread).
2. **Full async with `kubernetes_asyncio`.** Pros: single-threaded, no locks for in-memory state. Cons: community port, not the official client the brief names; API docs lag the official client; async everywhere raises the bar for tests.
3. **Separate worker process (queue in Redis).** Pros: survives restarts, scalable. Cons: another component in an 8 GB VM; out of proportion for the load.

## Decision

Option 1. Bounded `asyncio.Queue` in the app, `K` consumer tasks each delegating one incident at a time to a thread, the whole action pipeline synchronous inside that thread.

## Consequences

- Dedup store and per-pod locks use `threading.Lock` (dedup runs in the handler on the event loop, but the requirement says thread-safe and tests exercise it from threads).
- Queue is in memory: events queued at shutdown are lost and counted (`kestrel_events_dropped_total{reason="shutdown"}`). Acceptable for v1; Falcosidekick does not replay, so this is noted in limitations.
- Kubernetes client objects are created once at startup and injected; no module-level globals (NFR-QUA-02).
- If load or HA ever matter, revisit with option 3.
