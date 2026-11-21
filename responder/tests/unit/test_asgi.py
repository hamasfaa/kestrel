import importlib
import logging
from collections.abc import Iterator

import pytest
from fastapi import FastAPI


@pytest.fixture
def preserve_root_logger() -> Iterator[None]:
    # Importing kestrel.asgi calls configure_logging, which replaces the root handlers.
    root = logging.getLogger()
    saved_handlers = root.handlers[:]
    saved_level = root.level
    try:
        yield
    finally:
        root.handlers[:] = saved_handlers
        root.setLevel(saved_level)


def test_asgi_exposes_app(preserve_root_logger: None) -> None:
    import kestrel.asgi as asgi

    importlib.reload(asgi)  # run the module body under the fixture's protection
    assert isinstance(asgi.app, FastAPI)
    assert asgi.app.title == "kestrel-responder"
