import json
import logging
from collections.abc import Iterator

import pytest

from kestrel.obs.logging import JsonFormatter, configure_logging


def format_record(record: logging.LogRecord) -> dict[str, object]:
    line = JsonFormatter().format(record)
    parsed: dict[str, object] = json.loads(line)
    return parsed


def make_record(**kwargs: object) -> logging.LogRecord:
    record = logging.LogRecord(
        name="kestrel.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="hello %s",
        args=("world",),
        exc_info=None,
    )
    for key, value in kwargs.items():
        setattr(record, key, value)
    return record


def test_base_fields_and_message_interpolation() -> None:
    parsed = format_record(make_record())
    assert parsed["level"] == "INFO"
    assert parsed["logger"] == "kestrel.test"
    assert parsed["log_type"] == "app"
    assert parsed["msg"] == "hello world"
    assert str(parsed["ts"]).endswith("Z")


def test_extra_fields_are_merged() -> None:
    parsed = format_record(make_record(extra_fields={"log_type": "audit", "incident_id": "inc-1"}))
    assert parsed["log_type"] == "audit"  # extra overrides the default
    assert parsed["incident_id"] == "inc-1"


def test_non_dict_extra_is_ignored() -> None:
    parsed = format_record(make_record(extra_fields="not-a-dict"))
    assert parsed["log_type"] == "app"


def test_exception_is_rendered() -> None:
    try:
        raise ValueError("boom")
    except ValueError:
        import sys

        record = make_record(exc_info=sys.exc_info())
    parsed = format_record(record)
    assert "ValueError: boom" in str(parsed["exc"])


@pytest.fixture
def preserve_root_logger() -> Iterator[None]:
    root = logging.getLogger()
    saved_handlers = root.handlers[:]
    saved_level = root.level
    try:
        yield
    finally:
        root.handlers[:] = saved_handlers
        root.setLevel(saved_level)


def test_configure_logging_writes_json_to_stdout(
    preserve_root_logger: None, capsys: pytest.CaptureFixture[str]
) -> None:
    configure_logging("DEBUG")
    root = logging.getLogger()
    assert len(root.handlers) == 1
    assert root.level == logging.DEBUG
    logging.getLogger("kestrel.x").info("ping")
    out = capsys.readouterr().out.strip()
    assert json.loads(out)["msg"] == "ping"


def test_configure_logging_is_idempotent(preserve_root_logger: None) -> None:
    configure_logging()
    configure_logging()
    assert len(logging.getLogger().handlers) == 1
