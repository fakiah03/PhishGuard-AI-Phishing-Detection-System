"""SQLAlchemy database models and helper utilities for PhishGuard AI."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ScanRecord(db.Model):
    """Stores completed security scan analyses without persisting sensitive raw text by default."""

    __tablename__ = "scan_records"

    id = db.Column(db.Integer, primary_key=True)
    scan_type = db.Column(db.String(20), nullable=False, index=True)  # url | email | message
    input_preview = db.Column(db.String(255), nullable=False)
    content_hash = db.Column(db.String(64), nullable=False, index=True)

    prediction_label = db.Column(db.String(60), nullable=False)
    phishing_probability = db.Column(db.Float, nullable=False)
    risk_score = db.Column(db.Integer, nullable=False)
    risk_level = db.Column(db.String(20), nullable=False, index=True)  # Low | Moderate | High

    indicators_json = db.Column(db.Text, nullable=False, default="[]")
    features_json = db.Column(db.Text, nullable=False, default="{}")
    recommendations_json = db.Column(db.Text, nullable=False, default="[]")
    explanation_summary = db.Column(db.Text, nullable=False, default="")

    model_name = db.Column(db.String(100), nullable=False, default="Unavailable")
    model_version = db.Column(db.String(30), nullable=False, default="1.0.0")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow, index=True)

    def to_dict(self) -> dict[str, Any]:
        """Serialize scan record into a JSON-safe dictionary."""
        created_iso = (
            self.created_at.replace(tzinfo=timezone.utc).isoformat()
            if self.created_at and self.created_at.tzinfo is None
            else (self.created_at.isoformat() if self.created_at else "")
        )
        return {
            "id": self.id,
            "scan_type": self.scan_type,
            "input_preview": self.input_preview,
            "content_hash": self.content_hash,
            "prediction_label": self.prediction_label,
            "phishing_probability": round(float(self.phishing_probability), 4),
            "risk_score": int(self.risk_score),
            "risk_level": self.risk_level,
            "indicators": json.loads(self.indicators_json or "[]"),
            "features": json.loads(self.features_json or "{}"),
            "recommendations": json.loads(self.recommendations_json or "[]"),
            "explanation_summary": self.explanation_summary,
            "model_name": self.model_name,
            "model_version": self.model_version,
            "created_at": created_iso,
        }


class AppSetting(db.Model):
    """Key-value store for persistent application settings."""

    __tablename__ = "app_settings"

    key = db.Column(db.String(64), primary_key=True)
    value = db.Column(db.String(255), nullable=False)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)


DEFAULT_SETTINGS: dict[str, str] = {
    "store_raw_content": "false",
    "moderate_risk_threshold": "35",
    "high_risk_threshold": "70",
}


def get_setting(key: str, default: str | None = None) -> str:
    """Read a persisted setting or fall back to DEFAULT_SETTINGS."""
    row = db.session.get(AppSetting, key)
    if row is not None:
        return row.value
    if default is not None:
        return default
    return DEFAULT_SETTINGS.get(key, "")


def set_setting(key: str, value: str) -> None:
    """Create or update a persisted setting."""
    row = db.session.get(AppSetting, key)
    if row is None:
        row = AppSetting(key=key, value=str(value), updated_at=_utcnow())
        db.session.add(row)
    else:
        row.value = str(value)
        row.updated_at = _utcnow()
    db.session.commit()


def get_all_settings() -> dict[str, str]:
    """Return all settings merged with defaults."""
    merged = dict(DEFAULT_SETTINGS)
    for row in AppSetting.query.all():
        merged[row.key] = row.value
    return merged
