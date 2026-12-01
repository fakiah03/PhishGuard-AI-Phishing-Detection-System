"""Page rendering blueprint for PhishGuard AI."""

from __future__ import annotations

from flask import Blueprint, abort, current_app, redirect, render_template, url_for

from services.database import ScanRecord, db

pages_bp = Blueprint("pages", __name__)


def _common_context(active_page: str, page_title: str) -> dict:
    scanner = current_app.extensions["scanner"]
    return {
        "active_page": active_page,
        "page_title": page_title,
        "system_status": scanner.get_system_status(),
    }


@pages_bp.get("/favicon.ico")
def favicon():
    return redirect(url_for("static", filename="img/logo.svg"))


@pages_bp.get("/")
def overview():
    return render_template("overview.html", **_common_context("overview", "Security Overview"))


@pages_bp.get("/url-scanner")
def url_scanner():
    return render_template("url_scanner.html", **_common_context("url_scanner", "URL Phishing Scanner"))


@pages_bp.get("/email-scanner")
def email_scanner():
    return render_template("email_scanner.html", **_common_context("email_scanner", "Email Phishing Detector"))


@pages_bp.get("/message-scanner")
def message_scanner():
    return render_template("message_scanner.html", **_common_context("message_scanner", "Scam Message Detector"))


@pages_bp.get("/history")
def scan_history():
    return render_template("history.html", **_common_context("history", "Scan History"))


@pages_bp.get("/results/<int:scan_id>")
def scan_result_detail(scan_id: int):
    record = db.session.get(ScanRecord, scan_id)
    if record is None:
        abort(404)
    return render_template(
        "scan_result.html",
        scan=record.to_dict(),
        **_common_context("history", f"Scan Result #{scan_id}"),
    )


@pages_bp.get("/threat-intelligence")
def threat_intelligence():
    return render_template(
        "threat_intelligence.html",
        **_common_context("threat_intelligence", "Threat Intelligence & Awareness"),
    )


@pages_bp.get("/model-performance")
def model_performance():
    return render_template(
        "model_performance.html",
        **_common_context("model_performance", "Model Performance & Evaluation"),
    )


@pages_bp.get("/settings")
def settings_page():
    return render_template("settings.html", **_common_context("settings", "Settings & Privacy"))
