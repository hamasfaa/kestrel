"""Request body size limiting.

The limit is enforced two ways: a fast Content-Length check, and counting bytes as the body streams
in, so a missing or dishonest Content-Length cannot push an unbounded body into memory.
"""

from __future__ import annotations

from starlette.requests import Request


class BodyTooLargeError(Exception):
    """Raised when the request body exceeds the configured limit."""


def content_length_exceeds(request: Request, limit: int) -> bool:
    value = request.headers.get("content-length")
    if value is None:
        return False
    try:
        return int(value) > limit
    except ValueError:
        return False


async def read_body_limited(request: Request, limit: int) -> bytes:
    """Read the body, raising BodyTooLargeError once more than `limit` bytes have arrived."""
    total = 0
    chunks: list[bytes] = []
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            raise BodyTooLargeError
        chunks.append(chunk)
    return b"".join(chunks)
