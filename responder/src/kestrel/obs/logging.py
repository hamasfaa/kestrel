"""Structured JSON logging: one JSON object per line on stdout.

Every record carries a ``log_type`` so a log pipeline can split audit records from application logs
(``"audit"`` vs ``"app"``). Callers attach structured fields with
``logger.info("msg", extra={"extra_fields": {...}})``; those keys merge into the line. No logging
framework is needed beyond the stdlib.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime

_EXTRA_KEY = "extra_fields"


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat().replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "log_type": "app",
            "msg": record.getMessage(),
        }
        extra = getattr(record, _EXTRA_KEY, None)
        if isinstance(extra, dict):
            payload.update(extra)
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO") -> None:
    """Send the root logger to stdout as JSON. Idempotent: replaces any existing handlers."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level.upper())
