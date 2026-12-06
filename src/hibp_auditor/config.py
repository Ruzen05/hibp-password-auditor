"""Typed application configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

DEFAULT_HIBP_API_BASE = "https://api.pwnedpasswords.com"
DEFAULT_HIBP_TIMEOUT_SECONDS = 10.0
DEFAULT_HIBP_ADD_PADDING = True
DEFAULT_WEB_HOST = "127.0.0.1"
DEFAULT_WEB_PORT = 8000


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or not raw.strip():
        return default
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"Invalid boolean configuration value: {raw!r}")


def _parse_float(raw: str | None, default: float, *, minimum: float = 0.1) -> float:
    if raw is None or not raw.strip():
        return default
    value = float(raw.strip())
    if value < minimum:
        raise ValueError(f"Configuration float must be >= {minimum}, got {value}")
    return value


def _parse_int(raw: str | None, default: int, *, minimum: int = 1, maximum: int = 65535) -> int:
    if raw is None or not raw.strip():
        return default
    value = int(raw.strip())
    if not (minimum <= value <= maximum):
        raise ValueError(f"Configuration integer must be in [{minimum}, {maximum}], got {value}")
    return value


@dataclass(frozen=True, slots=True)
class AppConfig:
    """Immutable application settings for HIBP k-Anonymity queries and Web UI."""

    hibp_api_base: str = DEFAULT_HIBP_API_BASE
    hibp_timeout_seconds: float = DEFAULT_HIBP_TIMEOUT_SECONDS
    hibp_add_padding: bool = DEFAULT_HIBP_ADD_PADDING
    web_host: str = DEFAULT_WEB_HOST
    web_port: int = DEFAULT_WEB_PORT

    def __post_init__(self) -> None:
        cleaned_base = self.hibp_api_base.strip().rstrip("/")
        if not cleaned_base.startswith(("https://", "http://")):
            raise ValueError("HIBP_API_BASE must start with http:// or https://")
        object.__setattr__(self, "hibp_api_base", cleaned_base)
        if self.hibp_timeout_seconds <= 0:
            raise ValueError("HIBP_TIMEOUT_SECONDS must be positive")
        if not (1 <= self.web_port <= 65535):
            raise ValueError("WEB_PORT must be between 1 and 65535")


def load_config(dotenv_path: Path | str | None = None) -> AppConfig:
    """Load configuration from `.env` (if present) and environment variables."""
    load_dotenv(dotenv_path=dotenv_path, override=False)
    return AppConfig(
        hibp_api_base=os.getenv("HIBP_API_BASE", DEFAULT_HIBP_API_BASE),
        hibp_timeout_seconds=_parse_float(
            os.getenv("HIBP_TIMEOUT_SECONDS"), DEFAULT_HIBP_TIMEOUT_SECONDS
        ),
        hibp_add_padding=_parse_bool(os.getenv("HIBP_ADD_PADDING"), DEFAULT_HIBP_ADD_PADDING),
        web_host=os.getenv("WEB_HOST", DEFAULT_WEB_HOST).strip() or DEFAULT_WEB_HOST,
        web_port=_parse_int(os.getenv("WEB_PORT"), DEFAULT_WEB_PORT),
    )
