"""Configuration loading and validation from TOML and environment variables."""

from __future__ import annotations

import os
import tomllib
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

DEFAULT_CONFIG_PATH = Path("config.toml")
DEFAULT_RULES_DIR = Path(__file__).resolve().parent / "detection" / "rules"
ENV_CONFIG_VAR = "LOGSENTINEL_CONFIG"
ENV_PREFIX = "LOGSENTINEL_"


class ConfigError(RuntimeError):
    """Raised when configuration cannot be read, parsed, or validated."""


class GeneralConfig(BaseModel):
    """General application and ingestion guardrail settings."""

    model_config = ConfigDict(extra="forbid")

    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    log_format: Literal["text", "json"] = "text"
    year_hint: int | None = Field(default=None, ge=1970, le=2100)
    max_line_length: int = Field(default=16384, ge=256, le=1_048_576)


class StorageConfig(BaseModel):
    """SQLite storage settings."""

    model_config = ConfigDict(extra="forbid")

    db_path: Path = Path("data/logsentinel.db")


class BruteForceConfig(BaseModel):
    """T1110 sliding-window brute-force detection parameters."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    threshold: int = Field(default=10, ge=1, le=100_000)
    window_seconds: int = Field(default=300, ge=1, le=86_400)
    escalate_on_success: bool = True


class SqliConfig(BaseModel):
    """T1190 SQL injection signature detection parameters."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True


class DetectionConfig(BaseModel):
    """Rule engine and detector settings."""

    model_config = ConfigDict(extra="forbid")

    rules_dir: Path = DEFAULT_RULES_DIR
    brute_force: BruteForceConfig = Field(default_factory=BruteForceConfig)
    sqli: SqliConfig = Field(default_factory=SqliConfig)


class ReportingConfig(BaseModel):
    """Report output settings."""

    model_config = ConfigDict(extra="forbid")

    output_dir: Path = Path("reports")
    default_formats: list[Literal["json", "markdown", "html"]] = Field(
        default_factory=lambda: ["json", "markdown", "html"]
    )


class ApiConfig(BaseModel):
    """FastAPI/Uvicorn server binding and security settings."""

    model_config = ConfigDict(extra="forbid")

    host: str = Field(default="127.0.0.1", min_length=1)
    port: int = Field(default=8000, ge=1, le=65535)
    allowed_roots: list[Path] = Field(default_factory=lambda: [Path(".")])
    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://127.0.0.1:8000", "http://localhost:8000"]
    )


class Settings(BaseModel):
    """Root validated configuration model for LogSentinel."""

    model_config = ConfigDict(extra="forbid")

    general: GeneralConfig = Field(default_factory=GeneralConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    detection: DetectionConfig = Field(default_factory=DetectionConfig)
    reporting: ReportingConfig = Field(default_factory=ReportingConfig)
    api: ApiConfig = Field(default_factory=ApiConfig)


def _coerce_env_value(raw: str, current_value: Any) -> Any:
    """Coerce an environment variable string using the target field's default shape."""
    if isinstance(current_value, bool):
        normalized = raw.strip().lower()
        if normalized in {"1", "true", "yes", "on"}:
            return True
        if normalized in {"0", "false", "no", "off"}:
            return False
        raise ConfigError(f"Invalid boolean override value: {raw!r}")

    if isinstance(current_value, int):
        try:
            return int(raw.strip())
        except ValueError as exc:
            raise ConfigError(f"Invalid integer override value: {raw!r}") from exc

    if isinstance(current_value, list):
        return [item.strip() for item in raw.split(",") if item.strip()]

    return raw


def _apply_env_overrides(data: dict[str, Any], environ: dict[str, str]) -> dict[str, Any]:
    """Apply LOGSENTINEL_<SECTION>__<KEY> overrides onto a mutable config dict."""
    defaults = Settings().model_dump()

    for env_key, env_val in environ.items():
        if not env_key.startswith(ENV_PREFIX) or env_key == ENV_CONFIG_VAR:
            continue

        suffix = env_key[len(ENV_PREFIX) :]
        parts = [part.lower() for part in suffix.split("__") if part]
        if not parts:
            continue

        target: dict[str, Any] = data
        default_cursor: Any = defaults
        valid_path = True

        for part in parts[:-1]:
            if not isinstance(default_cursor, dict) or part not in default_cursor:
                valid_path = False
                break
            if part not in target or not isinstance(target[part], dict):
                target[part] = {}
            target = target[part]
            default_cursor = default_cursor[part]

        leaf = parts[-1]
        if not valid_path or not isinstance(default_cursor, dict) or leaf not in default_cursor:
            raise ConfigError(f"Unknown configuration override environment variable: {env_key}")

        target[leaf] = _coerce_env_value(env_val, default_cursor[leaf])

    return data


def load_config(
    config_path: Path | str | None = None,
    environ: dict[str, str] | None = None,
) -> Settings:
    """Load configuration from TOML file (if present) and apply env overrides.

    Resolution order:
    1. Explicit `config_path` (raises ConfigError if missing).
    2. Path in `LOGSENTINEL_CONFIG` env var (raises ConfigError if missing).
    3. `./config.toml` if present; otherwise built-in defaults.
    4. `LOGSENTINEL_*` environment variable overrides.
    """
    env = dict(os.environ) if environ is None else dict(environ)

    resolved_path: Path | None = None
    explicit = False

    if config_path is not None:
        resolved_path = Path(config_path)
        explicit = True
    elif ENV_CONFIG_VAR in env and env[ENV_CONFIG_VAR].strip():
        resolved_path = Path(env[ENV_CONFIG_VAR].strip())
        explicit = True
    elif DEFAULT_CONFIG_PATH.exists():
        resolved_path = DEFAULT_CONFIG_PATH

    raw_data: dict[str, Any] = {}
    if resolved_path is not None:
        if not resolved_path.is_file():
            raise ConfigError(f"Configuration file not found: {resolved_path}")
        try:
            with resolved_path.open("rb") as handle:
                parsed = tomllib.load(handle)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise ConfigError(f"Failed to parse TOML config {resolved_path}: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ConfigError(f"Configuration root must be a TOML table: {resolved_path}")
        raw_data = parsed
    elif explicit:
        raise ConfigError("Configuration path could not be resolved")

    merged = _apply_env_overrides(raw_data, env)

    try:
        return Settings.model_validate(merged)
    except ValidationError as exc:
        raise ConfigError(f"Invalid configuration: {exc}") from exc
