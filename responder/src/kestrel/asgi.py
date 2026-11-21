"""ASGI entrypoint for the server: ``uvicorn kestrel.asgi:app``.

Builds the application from environment settings and configures JSON logging once, at import time,
so uvicorn gets a ready ``app``. Tests use ``create_app`` directly and do not import this module as
a side effect.
"""

from __future__ import annotations

from kestrel.config import Settings
from kestrel.main import create_app
from kestrel.obs.logging import configure_logging

settings = Settings()
configure_logging(settings.log_level)
app = create_app(settings)
