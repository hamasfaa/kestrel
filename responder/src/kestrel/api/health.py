"""Liveness and readiness probes.

`/healthz` is liveness: the process is up and, if a worker pool is wired, its consumer tasks are
still alive. A dead pool means restart. `/readyz` is readiness: fail during shutdown and when the
queue is nearly full so the orchestrator stops sending traffic (FR-ING-06, FR-ING-07). Checks that
need external state (policy loaded, evidence dir writable, recent API probe) are added as those
subsystems land.
"""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter()

# Fail readiness before the queue is completely full, so traffic drains off while room remains.
_QUEUE_READY_CEILING = 0.9


@router.get("/healthz")
async def healthz(request: Request) -> JSONResponse:
    pool = request.app.state.sink
    if hasattr(pool, "workers_alive") and not pool.workers_alive:
        return JSONResponse({"status": "unhealthy", "reason": "workers_down"}, status_code=503)
    return JSONResponse({"status": "ok"})


@router.get("/readyz")
async def readyz(request: Request) -> JSONResponse:
    pool = request.app.state.sink
    failing: list[str] = []
    if getattr(pool, "is_shutting_down", False):
        failing.append("shutting_down")
    if hasattr(pool, "workers_alive") and not pool.workers_alive:
        failing.append("workers_down")
    if getattr(pool, "queue_fill_ratio", 0.0) >= _QUEUE_READY_CEILING:
        failing.append("queue_saturated")
    if failing:
        return JSONResponse({"status": "not_ready", "failing": failing}, status_code=503)
    return JSONResponse({"status": "ready"})
