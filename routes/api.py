"""REST API blueprint for PhishGuard AI."""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from flask import Blueprint, Response, current_app, jsonify, request
from sqlalchemy import func

from services.database import ScanRecord, db, get_all_settings, get_setting, set_setting
from services.scanner import ModelUnavailableError

api_bp = Blueprint("api", __name__, url_prefix="/api")

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _sanitize_text(raw: Any, max_len: int) -> str:
    if not isinstance(raw, str):
        return ""
    cleaned = _CONTROL_CHARS_RE.sub("", raw).strip()
    return cleaned[:max_len]


def _csv_safe(value: Any) -> str:
    """Neutralize CSV formula injection (=, +, -, @) when exporting spreadsheets."""
    text = str(value if value is not None else "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


def _get_thresholds() -> tuple[int, int]:
    try:
        mod_t = int(get_setting("moderate_risk_threshold", "35"))
        high_t = int(get_setting("high_risk_threshold", "70"))
    except ValueError:
        return 35, 70
    mod_t = max(10, min(mod_t, 60))
    high_t = max(mod_t + 10, min(high_t, 95))
    return mod_t, high_t


def _save_scan(result: dict[str, Any]) -> ScanRecord:
    record = ScanRecord(
        scan_type=result["scan_type"],
        input_preview=result["input_preview"],
        content_hash=result["content_hash"],
        prediction_label=result["prediction_label"],
        phishing_probability=result["phishing_probability"],
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        indicators_json=json.dumps(result["indicators"]),
        features_json=json.dumps(result["features"]),
        recommendations_json=json.dumps(result["recommendations"]),
        explanation_summary=result["explanation_summary"],
        model_name=result["model_name"],
        model_version=result["model_version"],
    )
    db.session.add(record)
    db.session.commit()
    return record


@api_bp.get("/status")
def system_status():
    scanner = current_app.extensions["scanner"]
    status = scanner.get_system_status()
    return jsonify(
        {
            "status": "operational" if (status["url_model_ready"] and status["text_model_ready"]) else "degraded",
            "models": status,
            "total_scans": ScanRecord.query.count(),
        }
    )


@api_bp.get("/dashboard")
def dashboard_summary():
    scanner = current_app.extensions["scanner"]

    total_scans = ScanRecord.query.count()
    low_risk = ScanRecord.query.filter_by(risk_level="Low").count()
    moderate_risk = ScanRecord.query.filter_by(risk_level="Moderate").count()
    high_risk = ScanRecord.query.filter_by(risk_level="High").count()
    potential_threats = moderate_risk + high_risk

    # Breakdown by scan type
    type_counts = {"url": 0, "email": 0, "message": 0}
    rows = (
        db.session.query(ScanRecord.scan_type, func.count(ScanRecord.id))
        .group_by(ScanRecord.scan_type)
        .all()
    )
    for stype, cnt in rows:
        if stype in type_counts:
            type_counts[stype] = int(cnt)

    # 7-day scanning trends (UTC dates)
    today = datetime.now(timezone.utc).date()
    days = [today - timedelta(days=i) for i in range(6, -1, -1)]
    day_keys = [d.isoformat() for d in days]
    trend_total = {k: 0 for k in day_keys}
    trend_threats = {k: 0 for k in day_keys}

    seven_days_ago = datetime.combine(days[0], datetime.min.time(), tzinfo=timezone.utc)
    recent_week = ScanRecord.query.filter(ScanRecord.created_at >= seven_days_ago).all()
    for rec in recent_week:
        if rec.created_at:
            d_key = rec.created_at.date().isoformat()
            if d_key in trend_total:
                trend_total[d_key] += 1
                if rec.risk_level in ("Moderate", "High"):
                    trend_threats[d_key] += 1

    recent_scans = [
        r.to_dict()
        for r in ScanRecord.query.order_by(ScanRecord.created_at.desc()).limit(6).all()
    ]

    metrics = scanner.get_model_metrics()
    metrics_summary = None
    if metrics:
        metrics_summary = {
            "url_model": {
                "name": metrics["url_model"]["selected_model"],
                "accuracy": metrics["url_model"]["metrics"]["accuracy"],
                "f1_score": metrics["url_model"]["metrics"]["f1_score"],
                "roc_auc": metrics["url_model"]["metrics"]["roc_auc"],
            },
            "text_model": {
                "name": metrics["text_model"]["selected_model"],
                "accuracy": metrics["text_model"]["metrics"]["accuracy"],
                "f1_score": metrics["text_model"]["metrics"]["f1_score"],
                "roc_auc": metrics["text_model"]["metrics"]["roc_auc"],
            },
        }

    return jsonify(
        {
            "stats": {
                "total_scans": total_scans,
                "potential_threats": potential_threats,
                "low_risk": low_risk,
                "moderate_risk": moderate_risk,
                "high_risk": high_risk,
            },
            "by_type": type_counts,
            "weekly_trends": {
                "labels": [d.strftime("%b %d") for d in days],
                "total": [trend_total[k] for k in day_keys],
                "threats": [trend_threats[k] for k in day_keys],
            },
            "recent_scans": recent_scans,
            "model_metrics_summary": metrics_summary,
        }
    )


@api_bp.post("/scan/url")
def scan_url_endpoint():
    payload = request.get_json(silent=True) or {}
    raw_url = _sanitize_text(payload.get("url", ""), max_len=2048)

    if not raw_url or len(raw_url) < 4:
        return jsonify({"error": "Please enter a valid URL to analyze (at least 4 characters)."}), 400
    if any(ch.isspace() for ch in raw_url):
        return jsonify({"error": "URLs cannot contain spaces. Please paste a single valid URL."}), 400
    if "." not in raw_url and "localhost" not in raw_url.lower():
        return jsonify({"error": "Please enter a URL containing a valid domain or IP address."}), 400

    scanner = current_app.extensions["scanner"]
    mod_t, high_t = _get_thresholds()
    try:
        result = scanner.scan_url(raw_url, moderate_threshold=mod_t, high_threshold=high_t)
    except ModelUnavailableError as exc:
        return jsonify({"error": str(exc)}), 503

    record = _save_scan(result)
    return jsonify(record.to_dict()), 201


@api_bp.post("/scan/email")
def scan_email_endpoint():
    payload = request.get_json(silent=True) or {}
    subject = _sanitize_text(payload.get("subject", ""), max_len=300)
    body = _sanitize_text(payload.get("content", ""), max_len=25000)

    combined = f"{subject}\n\n{body}".strip() if subject else body
    if len(combined) < 10:
        return jsonify({"error": "Please paste email content (at least 10 characters) for analysis."}), 400

    scanner = current_app.extensions["scanner"]
    mod_t, high_t = _get_thresholds()
    store_raw = get_setting("store_raw_content", "false").lower() == "true"

    try:
        result = scanner.scan_text(
            combined,
            scan_type="email",
            store_raw_content=store_raw,
            moderate_threshold=mod_t,
            high_threshold=high_t,
        )
    except ModelUnavailableError as exc:
        return jsonify({"error": str(exc)}), 503

    record = _save_scan(result)
    return jsonify(record.to_dict()), 201


@api_bp.post("/scan/message")
def scan_message_endpoint():
    payload = request.get_json(silent=True) or {}
    content = _sanitize_text(payload.get("content", ""), max_len=10000)

    if len(content) < 8:
        return jsonify({"error": "Please paste a message (at least 8 characters) to analyze."}), 400

    scanner = current_app.extensions["scanner"]
    mod_t, high_t = _get_thresholds()
    store_raw = get_setting("store_raw_content", "false").lower() == "true"

    try:
        result = scanner.scan_text(
            content,
            scan_type="message",
            store_raw_content=store_raw,
            moderate_threshold=mod_t,
            high_threshold=high_t,
        )
    except ModelUnavailableError as exc:
        return jsonify({"error": str(exc)}), 503

    record = _save_scan(result)
    return jsonify(record.to_dict()), 201


def _filtered_scans_query():
    query = ScanRecord.query
    q = (request.args.get("q") or "").strip()
    scan_type = (request.args.get("scan_type") or "").strip().lower()
    risk_level = (request.args.get("risk_level") or "").strip()
    date_from = (request.args.get("date_from") or "").strip()
    date_to = (request.args.get("date_to") or "").strip()

    if q:
        like_pattern = f"%{q}%"
        query = query.filter(
            db.or_(
                ScanRecord.input_preview.ilike(like_pattern),
                ScanRecord.prediction_label.ilike(like_pattern),
                ScanRecord.content_hash.ilike(like_pattern),
            )
        )
    if scan_type in ("url", "email", "message"):
        query = query.filter(ScanRecord.scan_type == scan_type)
    if risk_level in ("Low", "Moderate", "High"):
        query = query.filter(ScanRecord.risk_level == risk_level)
    if date_from:
        try:
            dt_from = datetime.fromisoformat(date_from).replace(tzinfo=timezone.utc)
            query = query.filter(ScanRecord.created_at >= dt_from)
        except ValueError:
            pass
    if date_to:
        try:
            dt_to = datetime.fromisoformat(date_to).replace(tzinfo=timezone.utc) + timedelta(days=1)
            query = query.filter(ScanRecord.created_at < dt_to)
        except ValueError:
            pass

    return query.order_by(ScanRecord.created_at.desc())


@api_bp.get("/scans")
def list_scans():
    try:
        limit = min(int(request.args.get("limit", 100)), 500)
    except ValueError:
        limit = 100
    records = _filtered_scans_query().limit(limit).all()
    return jsonify({"scans": [r.to_dict() for r in records], "count": len(records)})


@api_bp.get("/scans/<int:scan_id>")
def get_scan(scan_id: int):
    record = db.session.get(ScanRecord, scan_id)
    if record is None:
        return jsonify({"error": "Scan record not found."}), 404
    return jsonify(record.to_dict())


@api_bp.delete("/scans/<int:scan_id>")
def delete_scan(scan_id: int):
    record = db.session.get(ScanRecord, scan_id)
    if record is None:
        return jsonify({"error": "Scan record not found."}), 404
    db.session.delete(record)
    db.session.commit()
    return jsonify({"deleted": True, "id": scan_id})


@api_bp.get("/scans/export")
def export_scans_csv():
    records = _filtered_scans_query().limit(1000).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "ID",
            "Timestamp (UTC)",
            "Scan Type",
            "Input Preview",
            "Risk Score",
            "Risk Level",
            "Phishing Probability",
            "Prediction",
            "Model Name",
            "Model Version",
            "Content SHA-256",
        ]
    )
    for r in records:
        d = r.to_dict()
        writer.writerow(
            [
                d["id"],
                d["created_at"],
                d["scan_type"],
                _csv_safe(d["input_preview"]),
                d["risk_score"],
                d["risk_level"],
                d["phishing_probability"],
                _csv_safe(d["prediction_label"]),
                _csv_safe(d["model_name"]),
                d["model_version"],
                d["content_hash"],
            ]
        )

    csv_data = buf.getvalue()
    return Response(
        csv_data,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=phishguard_scan_history.csv"},
    )


@api_bp.get("/metrics")
def model_metrics():
    scanner = current_app.extensions["scanner"]
    metrics = scanner.get_model_metrics()
    if metrics is None:
        return jsonify(
            {
                "available": False,
                "message": "Model evaluation metrics are not available yet. Run `python -m ml.train_models` to train and evaluate models.",
            }
        ), 200
    return jsonify({"available": True, **metrics})


@api_bp.get("/settings")
def read_settings():
    return jsonify({"settings": get_all_settings()})


@api_bp.put("/settings")
def update_settings():
    payload = request.get_json(silent=True) or {}

    if "store_raw_content" in payload:
        val = "true" if str(payload["store_raw_content"]).lower() in ("true", "1", "yes") else "false"
        set_setting("store_raw_content", val)

    mod_t = payload.get("moderate_risk_threshold")
    high_t = payload.get("high_risk_threshold")
    if mod_t is not None or high_t is not None:
        cur_mod, cur_high = _get_thresholds()
        try:
            new_mod = int(mod_t) if mod_t is not None else cur_mod
            new_high = int(high_t) if high_t is not None else cur_high
        except (TypeError, ValueError):
            return jsonify({"error": "Thresholds must be valid integers."}), 400
        if not (10 <= new_mod <= 60) or not (new_mod + 10 <= new_high <= 95):
            return jsonify(
                {
                    "error": "Moderate threshold must be 10–60 and High threshold must be at least 10 points higher (up to 95)."
                }
            ), 400
        set_setting("moderate_risk_threshold", str(new_mod))
        set_setting("high_risk_threshold", str(new_high))

    return jsonify({"settings": get_all_settings(), "message": "Settings updated successfully."})
