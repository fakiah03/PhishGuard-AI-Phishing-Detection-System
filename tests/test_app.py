"""Pytest test suite for PhishGuard AI.

Covers lexical feature extraction, NLP indicator extraction, Flask routes,
REST API endpoints, privacy redaction defaults, security headers, CSV export,
and graceful handling when model files are unavailable.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app import create_app
from config import TestingConfig
from ml.text_features import extract_text_indicators, preprocess_text_for_ml
from ml.url_features import explain_url_features, extract_url_features


@pytest.fixture()
def app():
    application = create_app(TestingConfig)
    with application.app_context():
        yield application


@pytest.fixture()
def client(app):
    return app.test_client()


# ---------------- Feature Engineering Tests ----------------


def test_url_feature_extraction_detects_phishing_traits():
    url = "http://192.168.0.10/paypal-verify/login.php?account=suspended&otp=1"
    feats = extract_url_features(url)
    assert feats["has_ip_address"] == 1.0
    assert feats["is_https"] == 0.0
    assert feats["num_suspicious_keywords"] >= 3.0
    assert feats["brand_in_non_root"] == 1.0

    explained = explain_url_features(url, feats)
    codes = {i["code"] for i in explained["indicators"]}
    assert "IP_ADDRESS_HOST" in codes
    assert "BRAND_IMPERSONATION" in codes
    assert "NO_HTTPS" in codes


def test_https_alone_includes_advisory_not_safe_guarantee():
    url = "https://secure-login-update.xyz/verify"
    feats = extract_url_features(url)
    assert feats["is_https"] == 1.0
    assert feats["suspicious_tld"] == 1.0

    explained = explain_url_features(url, feats)
    https_notes = [i for i in explained["indicators"] if i["code"] == "HTTPS_ADVISORY"]
    assert len(https_notes) == 1
    assert "not proof of legitimacy" in https_notes[0]["title"].lower()


def test_text_preprocessing_and_indicators():
    msg = (
        "URGENT: Your bank account will be suspended within 24 hours! "
        "Verify your password and OTP at http://bit.ly/fake-bank-login"
    )
    cleaned = preprocess_text_for_ml(msg)
    assert "urltoken" in cleaned
    assert "http://" not in cleaned

    analysis = extract_text_indicators(msg, scan_type="message")
    codes = {i["code"] for i in analysis["indicators"]}
    assert "URGENCY_PRESSURE" in codes
    assert "CREDENTIAL_REQUEST" in codes
    assert "SUSPICIOUS_EMBEDDED_LINK" in codes


# ---------------- Page Routes & Security Headers ----------------


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/url-scanner",
        "/email-scanner",
        "/message-scanner",
        "/history",
        "/threat-intelligence",
        "/model-performance",
        "/settings",
    ],
)
def test_pages_render_with_security_headers(client, path):
    resp = client.get(path)
    assert resp.status_code == 200
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert "default-src 'self'" in resp.headers.get("Content-Security-Policy", "")


# ---------------- API & Scanner Integration Tests ----------------


def test_url_scan_validation_and_persistence(client):
    # Invalid inputs
    bad = client.post("/api/scan/url", json={"url": ""})
    assert bad.status_code == 400

    spaces = client.post("/api/scan/url", json={"url": "http://bad url.com"})
    assert spaces.status_code == 400

    # Valid URL scan
    resp = client.post(
        "/api/scan/url",
        json={"url": "http://192.168.1.50/paypal-verify/login.php?confirm=1"},
    )
    assert resp.status_code == 201
    data = resp.get_json()
    assert data["scan_type"] == "url"
    assert 0 <= data["risk_score"] <= 100
    assert data["risk_level"] in ("Low", "Moderate", "High")
    assert len(data["recommendations"]) >= 1

    # Inspect saved record via detail page and API
    scan_id = data["id"]
    detail_api = client.get(f"/api/scans/{scan_id}")
    assert detail_api.status_code == 200
    detail_page = client.get(f"/results/{scan_id}")
    assert detail_page.status_code == 200


def test_email_and_message_scans_redact_raw_content_by_default(client):
    secret_phrase = "MY_PRIVATE_SECRET_ACCOUNT_998877"
    email_resp = client.post(
        "/api/scan/email",
        json={
            "subject": "Urgent account notice",
            "content": f"Please verify your password immediately for {secret_phrase} at http://bit.ly/test",
        },
    )
    assert email_resp.status_code == 201
    email_data = email_resp.get_json()
    assert secret_phrase not in email_data["input_preview"]
    assert email_data["input_preview"].startswith("[Redacted email")

    msg_resp = client.post(
        "/api/scan/message",
        json={
            "content": f"Congratulations! Claim your prize now for {secret_phrase} via http://claim-bonus.xyz"
        },
    )
    assert msg_resp.status_code == 201
    msg_data = msg_resp.get_json()
    assert secret_phrase not in msg_data["input_preview"]
    assert msg_data["input_preview"].startswith("[Redacted message")


def test_history_filtering_csv_export_and_deletion(client):
    r1 = client.post("/api/scan/url", json={"url": "https://www.python.org/downloads/"}).get_json()
    r2 = client.post(
        "/api/scan/message",
        json={"content": "URGENT! Claim your free $1000 prize now by sending your bank account details."},
    ).get_json()

    all_scans = client.get("/api/scans").get_json()
    assert all_scans["count"] == 2

    url_only = client.get("/api/scans?scan_type=url").get_json()
    assert url_only["count"] == 1
    assert url_only["scans"][0]["id"] == r1["id"]

    # CSV Export
    csv_resp = client.get("/api/scans/export")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.content_type
    assert "Timestamp (UTC)" in csv_resp.get_data(as_text=True)

    # Dashboard reflects real DB count
    dash = client.get("/api/dashboard").get_json()
    assert dash["stats"]["total_scans"] == 2

    # Delete one record
    del_resp = client.delete(f"/api/scans/{r2['id']}")
    assert del_resp.status_code == 200
    assert client.get("/api/scans").get_json()["count"] == 1


def test_settings_update_and_validation(client):
    bad = client.put(
        "/api/settings",
        json={"moderate_risk_threshold": 80, "high_risk_threshold": 70},
    )
    assert bad.status_code == 400

    ok = client.put(
        "/api/settings",
        json={"store_raw_content": False, "moderate_risk_threshold": 30, "high_risk_threshold": 75},
    )
    assert ok.status_code == 200
    settings = ok.get_json()["settings"]
    assert settings["moderate_risk_threshold"] == "30"
    assert settings["high_risk_threshold"] == "75"


def test_missing_models_return_503_not_fake_predictions(tmp_path: Path):
    class MissingModelConfig(TestingConfig):
        URL_MODEL_PATH = tmp_path / "nonexistent_url.joblib"
        TEXT_MODEL_PATH = tmp_path / "nonexistent_text.joblib"
        METRICS_PATH = tmp_path / "nonexistent_metrics.json"

    app = create_app(MissingModelConfig)
    client = app.test_client()

    resp = client.post("/api/scan/url", json={"url": "https://example.com"})
    assert resp.status_code == 503
    assert "not trained" in resp.get_json()["error"].lower()

    metrics_resp = client.get("/api/metrics")
    assert metrics_resp.status_code == 200
    assert metrics_resp.get_json()["available"] is False


def test_favicon_and_404_error_page_render_cleanly(client):
    fav = client.get("/favicon.ico")
    assert fav.status_code in (200, 302)

    not_found = client.get("/this-page-does-not-exist")
    assert not_found.status_code == 404
    assert b"Error 404" in not_found.data
