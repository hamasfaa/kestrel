import json
from pathlib import Path

import pytest

from kestrel.config import Settings
from kestrel.models.falco import FalcoEvent
from kestrel.models.incident import Incident, new_incident_id
from kestrel.pipeline.sink import NullSink, SubmitResult

FIXTURES = Path(__file__).parents[1] / "fixtures" / "falco"


def event_without_context() -> FalcoEvent:
    data = json.loads((FIXTURES / "02-sensitive-file.json").read_text())
    data["output_fields"] = {}
    return FalcoEvent.model_validate(data)


def test_incident_id_format() -> None:
    iid = new_incident_id()
    assert iid.startswith("inc-")
    assert len(iid.split("-")) == 3


def test_incident_from_event_requires_pod_context() -> None:
    with pytest.raises(ValueError, match="no pod context"):
        Incident.from_event(event_without_context())


def test_settings_reads_token_from_file(tmp_path: Path) -> None:
    f = tmp_path / "token"
    f.write_text("  file-token\n")
    settings = Settings(webhook_token_file=f)
    assert settings.resolved_webhook_token() == "file-token"


def test_settings_prefers_file_over_inline(tmp_path: Path) -> None:
    f = tmp_path / "token"
    f.write_text("file-token")
    settings = Settings(webhook_token_file=f, webhook_token="inline")
    assert settings.resolved_webhook_token() == "file-token"


def test_settings_without_token_raises() -> None:
    with pytest.raises(RuntimeError, match="no webhook token"):
        Settings().resolved_webhook_token()


def test_discord_url_from_file_is_stripped(tmp_path: Path) -> None:
    f = tmp_path / "discord"
    f.write_text("  https://discord.test/hook\n")
    assert Settings(discord_webhook_url_file=f).resolved_discord_webhook_url() == (
        "https://discord.test/hook"
    )


def test_discord_url_prefers_file_over_inline(tmp_path: Path) -> None:
    f = tmp_path / "discord"
    f.write_text("https://discord.test/from-file")
    settings = Settings(discord_webhook_url_file=f, discord_webhook_url="https://inline")
    assert settings.resolved_discord_webhook_url() == "https://discord.test/from-file"


def test_discord_url_absent_is_none() -> None:
    assert Settings().resolved_discord_webhook_url() is None


def test_discord_url_missing_file_falls_back_to_inline(tmp_path: Path) -> None:
    # The Deployment sets the file path even when the optional Secret is absent, so the file may not
    # exist; that must not crash. Here it falls back to the inline value.
    missing = tmp_path / "does-not-exist"
    settings = Settings(discord_webhook_url_file=missing, discord_webhook_url="https://inline")
    assert settings.resolved_discord_webhook_url() == "https://inline"


def test_discord_url_empty_file_is_none(tmp_path: Path) -> None:
    f = tmp_path / "discord"
    f.write_text("   \n")
    assert Settings(discord_webhook_url_file=f).resolved_discord_webhook_url() is None


@pytest.mark.anyio
async def test_null_sink_accepts() -> None:
    data = json.loads((FIXTURES / "02-sensitive-file.json").read_text())
    incident = Incident.from_event(FalcoEvent.model_validate(data))
    assert await NullSink().submit(incident) is SubmitResult.ACCEPTED


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"
