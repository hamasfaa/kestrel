"""Runtime settings, loaded from KESTREL_* environment variables (and secret files).

Secrets come from files, not env vars, so they never show up in `kubectl describe` or an environment
dump. This module grows as later tasks need more settings.
"""

from __future__ import annotations

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KESTREL_", frozen=True)

    # Shared secret for the Falcosidekick webhook. Read from a file mounted from a Secret; a direct
    # value (webhook_token) exists mainly for tests.
    webhook_token_file: Path | None = None
    webhook_token: str | None = None

    max_body_bytes: int = Field(default=65536, ge=1)
    port: int = Field(default=8080, ge=1, le=65535)
    log_level: str = "INFO"

    def resolved_webhook_token(self) -> str:
        if self.webhook_token_file is not None:
            return self.webhook_token_file.read_text(encoding="utf-8").strip()
        if self.webhook_token is not None:
            return self.webhook_token
        raise RuntimeError("no webhook token configured (set KESTREL_WEBHOOK_TOKEN_FILE)")
