"""Validated settings for the Flask API and standalone workers."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path

from flask import Flask, current_app, has_app_context
from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_LEGACY_ROOT = Path("/home/smart-envo/smartfirewall-backend")
_LEGACY_ENV_FILE = _LEGACY_ROOT / ".env"
_DEFAULT_OPENAI_MODEL = "gpt-5.4-mini"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        case_sensitive=True,
        env_file_encoding="utf-8",
        extra="ignore",
        hide_input_in_errors=True,
    )

    ENABLE_EDGE_OPERATIONS: bool = False
    AP_IFACE: str = "wlan0"
    WAN_IFACE: str = "eth0"
    APP_PORT: int = Field(default=5000, ge=1, le=65535)
    DB_PATH: str | None = None
    LEASES_PATH: str = "/var/lib/misc/dnsmasq.leases"
    DOMAINS_FILE: str = "/etc/dnsmasq-filtered.d/domains.conf"
    FILTERED_DNS_SERVICE: str = "dnsmasq-filtered"
    BACKUP_DIR: str | None = None

    ADMIN_API_KEY: SecretStr = SecretStr("")
    FRONTEND_SHARED_SECRET: SecretStr = SecretStr("")
    TRUST_FRONTEND_EMAIL_AUTH: bool = True

    SMTP_HOST: str = ""
    SMTP_PORT: int = Field(default=587, ge=1, le=65535)
    SMTP_USER: str = ""
    SMTP_PASS: SecretStr = SecretStr("")
    SMTP_FROM: str = ""
    ALERT_EMAIL_TO: str = ""
    SMTP_USE_TLS: bool = True

    OPENAI_API_KEY: SecretStr = SecretStr("")
    OPENAI_MODEL: str = _DEFAULT_OPENAI_MODEL

    @field_validator(
        "ENABLE_EDGE_OPERATIONS", "TRUST_FRONTEND_EMAIL_AUTH", "SMTP_USE_TLS", mode="before"
    )
    @classmethod
    def parse_explicit_true(cls, value: object) -> object:
        # Retain the deployed settings' true/false convention.
        return value.lower() == "true" if isinstance(value, str) else value


def load_config(app: Flask, overrides: Mapping[str, object] | None = None) -> None:
    configured_file = os.getenv("SMART_ENVO_ENV_FILE")
    env_file = Path(configured_file) if configured_file else (_LEGACY_ENV_FILE, Path(".env"))
    # BaseSettings accepts this per-instance option even with a generated subclass signature.
    settings = Settings(_env_file=env_file)  # type: ignore[call-arg]

    for name, value in settings:
        app.config[name] = value.get_secret_value() if isinstance(value, SecretStr) else value

    if overrides is not None:
        app.config.update(overrides)

    instance = Path(app.instance_path)
    edge_enabled = app.config["ENABLE_EDGE_OPERATIONS"] is True
    if not app.config["DB_PATH"]:
        default_path = _LEGACY_ROOT if edge_enabled else instance
        app.config["DB_PATH"] = str(default_path / "iot.db")
    if not app.config["BACKUP_DIR"]:
        backup_dir = (
            _LEGACY_ROOT.parent / "smartfirewall-backups" if edge_enabled else instance / "backups"
        )
        app.config["BACKUP_DIR"] = str(backup_dir)


def get_openai_config() -> tuple[str, str]:
    """Return the provider credentials and model for the active API or worker."""

    if has_app_context():
        return current_app.config["OPENAI_API_KEY"], current_app.config["OPENAI_MODEL"]
    return os.getenv("OPENAI_API_KEY", ""), os.getenv("OPENAI_MODEL", _DEFAULT_OPENAI_MODEL)
