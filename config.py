"""Application configuration for PhishGuard AI.

Loads settings from environment variables with safe local defaults.
"""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _as_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


class Config:
    """Base configuration shared across environments."""

    # Security
    SECRET_KEY: str = os.environ.get("SECRET_KEY", "dev-phishguard-change-me-in-prod")
    WTF_CSRF_ENABLED: bool = True
    WTF_CSRF_TIME_LIMIT: int | None = 3600
    SESSION_COOKIE_HTTPONLY: bool = True
    SESSION_COOKIE_SAMESITE: str = "Lax"

    # Request size limit (default 64 KB to prevent payload abuse)
    MAX_CONTENT_LENGTH: int = int(os.environ.get("MAX_CONTENT_LENGTH", 65536))

    # Database
    INSTANCE_DIR: Path = BASE_DIR / "instance"
    INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    _default_db = f"sqlite:///{(INSTANCE_DIR / 'phishguard.db').as_posix()}"
    SQLALCHEMY_DATABASE_URI: str = os.environ.get("DATABASE_URL", _default_db)
    SQLALCHEMY_TRACK_MODIFICATIONS: bool = False

    # Rate Limiting
    RATELIMIT_STORAGE_URI: str = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_DEFAULT: str = os.environ.get("RATE_LIMIT_DEFAULT", "500 per day;120 per hour")
    RATELIMIT_SCAN: str = os.environ.get("RATE_LIMIT_SCAN", "30 per minute")

    # Privacy defaults: do not persist raw sensitive email/message content
    STORE_RAW_CONTENT: bool = _as_bool(os.environ.get("STORE_RAW_CONTENT"), default=False)

    # Paths for ML artifacts
    MODELS_DIR: Path = BASE_DIR / "models"
    DATASETS_DIR: Path = BASE_DIR / "datasets"
    URL_MODEL_PATH: Path = MODELS_DIR / "url_phishing_model.joblib"
    TEXT_MODEL_PATH: Path = MODELS_DIR / "text_phishing_model.joblib"
    METRICS_PATH: Path = MODELS_DIR / "model_metrics.json"


class TestingConfig(Config):
    """Configuration used by Pytest test suite."""

    TESTING: bool = True
    WTF_CSRF_ENABLED: bool = False
    SQLALCHEMY_DATABASE_URI: str = "sqlite:///:memory:"
    RATELIMIT_ENABLED: bool = False
