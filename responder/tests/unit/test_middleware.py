import pytest
from starlette.requests import Request

from kestrel.api.middleware import content_length_exceeds


def make_request(headers: dict[str, str]) -> Request:
    scope = {
        "type": "http",
        "headers": [(k.encode(), v.encode()) for k, v in headers.items()],
    }
    return Request(scope)


@pytest.mark.parametrize(
    ("headers", "limit", "expected"),
    [
        ({"content-length": "200"}, 100, True),
        ({"content-length": "50"}, 100, False),
        ({}, 100, False),
        ({"content-length": "not-a-number"}, 100, False),
    ],
)
def test_content_length_exceeds(headers: dict[str, str], limit: int, expected: bool) -> None:
    assert content_length_exceeds(make_request(headers), limit) is expected
