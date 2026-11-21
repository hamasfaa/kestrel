"""Prometheus scrape endpoint. Shares the app port; the NetworkPolicy restricts who can reach it."""

from __future__ import annotations

from fastapi import APIRouter, Request, Response

router = APIRouter()


@router.get("/metrics")
async def metrics(request: Request) -> Response:
    data, content_type = request.app.state.metrics.render()
    return Response(content=data, media_type=content_type)
