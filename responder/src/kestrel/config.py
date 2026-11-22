"""Runtime settings, loaded from KESTREL_* environment variables (and secret files).

Secrets come from files, not env vars, so they never show up in `kubectl describe` or an environment
dump. This module grows as later tasks need more settings.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KESTREL_", frozen=True)

    # Shared secret for the Falcosidekick webhook. Read from a file mounted from a Secret; a direct
    # value (webhook_token) exists mainly for tests.
    webhook_token_file: Path | None = None
    webhook_token: str | None = None

    # Namespaces the responder is allowed to act in (FR-SAF-04). Accepts a comma-separated string
    # (KESTREL_TARGET_NAMESPACES="vuln-app,team-a") or a list. Must match the Helm value that
    # renders the RoleBindings, or actions get a 403 at apply time. NoDecode stops pydantic-settings
    # from JSON-decoding the env value, so the validator below can split a plain comma string.
    target_namespaces: Annotated[frozenset[str], NoDecode] = frozenset()

    @field_validator("target_namespaces", mode="before")
    @classmethod
    def _split_namespaces(cls, value: object) -> object:
        if isinstance(value, str):
            return [part.strip() for part in value.split(",") if part.strip()]
        return value

    max_body_bytes: int = Field(default=65536, ge=1)
    port: int = Field(default=8080, ge=1, le=65535)
    log_level: str = "INFO"

    # Worker pool (ADR-0004). Defaults sized for the lab's tens-of-events-per-minute load.
    queue_size: int = Field(default=256, ge=1)
    workers: int = Field(default=4, ge=1)
    # Grace period for draining the queue on SIGTERM. Keep below the Kubernetes termination grace
    # period (default 30s) so the drain finishes before the process is killed.
    shutdown_grace_seconds: float = Field(default=25.0, ge=0)

    # PVC mount where collect_evidence writes. Sensitive: only the responder and the read-only
    # reader pod mount it.
    evidence_dir: Path = Path("/evidence")

    # Response policy file, mounted read-only from the ConfigMap (design section 10).
    policy_path: Path = Path("/etc/kestrel/policy.yaml")
    # Global dry-run override. Can only force dry-run ON: effective dry-run is the OR of this, the
    # policy default and the matched rule (no layer can turn it off when another turns it on).
    force_dry_run: bool = False

    # Discord webhook for Kestrel response summaries (FR-ACT-01). Secret, so read from a file
    # mounted from a Secret; a direct value exists mainly for tests. Absent -> notify is skipped.
    discord_webhook_url_file: Path | None = None
    discord_webhook_url: str | None = None

    def resolved_discord_webhook_url(self) -> str | None:
        # The Deployment always sets the file path, but the projected Secret is optional: when the
        # Discord Secret (or its key) is absent the file never appears. A missing or empty file
        # means "not configured" -> fall back to the inline value (tests) or None, so notify is
        # skipped rather than crashing startup.
        if self.discord_webhook_url_file is not None and self.discord_webhook_url_file.exists():
            return self.discord_webhook_url_file.read_text(encoding="utf-8").strip() or None
        return self.discord_webhook_url

    def resolved_webhook_token(self) -> str:
        if self.webhook_token_file is not None:
            return self.webhook_token_file.read_text(encoding="utf-8").strip()
        if self.webhook_token is not None:
            return self.webhook_token
        raise RuntimeError("no webhook token configured (set KESTREL_WEBHOOK_TOKEN_FILE)")
