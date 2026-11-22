"""Discord notifier port and client (FR-ACT-01, design 6.5).

The action builds the message; this client only transports it. The webhook URL is a secret and is
never logged or placed in an error message. A single Discord ``429`` is honored once when its
``retry_after`` is within the cap; anything else (or a second failure) raises ``NotifyError``.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Protocol

import httpx

_TOO_MANY_REQUESTS = 429
_CLIENT_ERROR_FLOOR = 400


class NotifyError(Exception):
    """Sending a Discord notification failed. Its message never contains the webhook URL."""


class Notifier(Protocol):
    def post(self, content: str) -> None: ...


class DiscordNotifier:
    """POSTs a message to a Discord webhook with all mentions disabled (``allowed_mentions``)."""

    def __init__(
        self,
        webhook_url: str,
        client: httpx.Client,
        *,
        timeout: float = 10.0,
        max_retry_after_s: float = 5.0,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._url = webhook_url
        self._client = client
        self._timeout = timeout
        self._max_retry_after_s = max_retry_after_s
        self._sleep = sleep

    def post(self, content: str) -> None:
        payload: dict[str, object] = {"content": content, "allowed_mentions": {"parse": []}}
        resp = self._send(payload)
        if resp.status_code == _TOO_MANY_REQUESTS:
            retry_after = _retry_after_seconds(resp)
            if retry_after > self._max_retry_after_s:
                raise NotifyError(
                    f"discord rate limited; retry_after {retry_after}s exceeds cap "
                    f"{self._max_retry_after_s}s"
                )
            self._sleep(retry_after)
            resp = self._send(payload)
        if resp.status_code >= _CLIENT_ERROR_FLOOR:
            raise NotifyError(f"discord returned status {resp.status_code}")

    def _send(self, payload: dict[str, object]) -> httpx.Response:
        try:
            return self._client.post(self._url, json=payload, timeout=self._timeout)
        except httpx.HTTPError as exc:
            raise NotifyError(f"discord request failed: {type(exc).__name__}") from exc


def _retry_after_seconds(resp: httpx.Response) -> float:
    """Discord's 429 carries ``retry_after`` (seconds) in the JSON body; fall back to the header.

    Unparseable -> infinity, so the caller fails rather than sleeping on a value it cannot trust.
    """
    try:
        body = resp.json()
    except (ValueError, TypeError):
        body = None
    if isinstance(body, dict) and "retry_after" in body:
        try:
            return float(body["retry_after"])
        except (TypeError, ValueError):
            pass
    header = resp.headers.get("Retry-After")
    if header is not None:
        try:
            return float(header)
        except ValueError:
            pass
    return float("inf")
