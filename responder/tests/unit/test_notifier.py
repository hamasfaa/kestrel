import json
from typing import Any

import httpx
import pytest

from kestrel.notifier import DiscordNotifier, NotifyError

URL = "https://discord.test/webhook"

Response = tuple[int, Any, dict[str, str]]


class Recorder:
    def __init__(self, responses: list[Response]) -> None:
        self._responses = iter(responses)
        self.payloads: list[dict[str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.payloads.append(json.loads(request.content))
        status, body, headers = next(self._responses)
        if body is None:
            return httpx.Response(status, headers=headers)
        return httpx.Response(status, json=body, headers=headers)


def make(responses: list[Response], **kw: Any) -> tuple[DiscordNotifier, Recorder, list[float]]:
    rec = Recorder(responses)
    client = httpx.Client(transport=httpx.MockTransport(rec))
    slept: list[float] = []
    notifier = DiscordNotifier(URL, client, sleep=slept.append, **kw)
    return notifier, rec, slept


def test_posts_content_with_mentions_disabled() -> None:
    notifier, rec, slept = make([(204, None, {})])
    notifier.post("hello")
    assert rec.payloads == [{"content": "hello", "allowed_mentions": {"parse": []}}]
    assert slept == []  # no rate limit, no sleep


def test_honors_retry_after_once_then_succeeds() -> None:
    notifier, rec, slept = make([(429, {"retry_after": 0.2}, {}), (204, None, {})])
    notifier.post("hi")
    assert slept == [0.2]
    assert len(rec.payloads) == 2  # retried exactly once


def test_retry_after_over_cap_fails_without_sleeping() -> None:
    notifier, rec, slept = make([(429, {"retry_after": 10.0}, {})], max_retry_after_s=5.0)
    with pytest.raises(NotifyError, match="rate limited"):
        notifier.post("hi")
    assert slept == []
    assert len(rec.payloads) == 1  # did not retry


def test_second_attempt_error_raises() -> None:
    notifier, _rec, slept = make([(429, {"retry_after": 0.1}, {}), (500, None, {})])
    with pytest.raises(NotifyError, match="status 500"):
        notifier.post("hi")
    assert slept == [0.1]


def test_retry_after_falls_back_to_header() -> None:
    notifier, _, slept = make(
        [(429, {"message": "limited"}, {"Retry-After": "0.3"}), (204, None, {})]
    )
    notifier.post("hi")
    assert slept == [0.3]


def test_unparseable_retry_after_fails() -> None:
    # No retry_after in body and no header -> infinity -> over cap -> fail, never sleep.
    notifier, _, slept = make([(429, {"message": "limited"}, {})])
    with pytest.raises(NotifyError, match="rate limited"):
        notifier.post("hi")
    assert slept == []


def test_bad_header_retry_after_fails() -> None:
    notifier, _, slept = make([(429, {"message": "x"}, {"Retry-After": "soon"})])
    with pytest.raises(NotifyError, match="rate limited"):
        notifier.post("hi")
    assert slept == []


def test_non_numeric_retry_after_falls_back_to_header() -> None:
    notifier, _, slept = make(
        [(429, {"retry_after": "soon"}, {"Retry-After": "0.2"}), (204, None, {})]
    )
    notifier.post("hi")
    assert slept == [0.2]  # body value unusable -> header used


def test_non_json_429_body_uses_header() -> None:
    limited = httpx.Response(429, content=b"not json", headers={"Retry-After": "0.4"})
    responses = iter([limited, httpx.Response(204)])

    def handler(request: httpx.Request) -> httpx.Response:
        return next(responses)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    slept: list[float] = []
    notifier = DiscordNotifier(URL, client, sleep=slept.append)
    notifier.post("hi")
    assert slept == [0.4]  # unparseable JSON body -> header used


def test_client_error_status_raises() -> None:
    notifier, _, _ = make([(403, None, {})])
    with pytest.raises(NotifyError, match="status 403"):
        notifier.post("hi")


def test_transport_error_raises_notify_error_without_url() -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    client = httpx.Client(transport=httpx.MockTransport(boom))
    notifier = DiscordNotifier(URL, client)
    with pytest.raises(NotifyError) as excinfo:
        notifier.post("hi")
    assert URL not in str(excinfo.value)  # the secret webhook URL is never leaked
