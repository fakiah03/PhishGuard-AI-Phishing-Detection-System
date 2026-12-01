"""Flask application factory and entry point for PhishGuard AI."""

from __future__ import annotations

import os
from typing import Type

from flask import Flask, jsonify, render_template, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFError, CSRFProtect

from config import Config
from routes.api import api_bp
from routes.pages import pages_bp
from services.database import db
from services.scanner import PhishGuardScanner

csrf = CSRFProtect()
limiter = Limiter(key_func=get_remote_address)


def create_app(config_class: Type[Config] = Config) -> Flask:
    """Create and configure the PhishGuard AI Flask application."""
    app = Flask(__name__)
    app.config.from_object(config_class)

    # Initialize extensions
    db.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    # Load ML scanner service
    scanner = PhishGuardScanner(
        url_model_path=app.config["URL_MODEL_PATH"],
        text_model_path=app.config["TEXT_MODEL_PATH"],
        metrics_path=app.config["METRICS_PATH"],
    )
    app.extensions["scanner"] = scanner

    # Register blueprints
    app.register_blueprint(pages_bp)
    app.register_blueprint(api_bp)

    # Apply rate limits specifically to scan POST endpoints
    scan_limit = app.config.get("RATELIMIT_SCAN", "30 per minute")
    for endpoint in (
        "api.scan_url_endpoint",
        "api.scan_email_endpoint",
        "api.scan_message_endpoint",
    ):
        view_func = app.view_functions.get(endpoint)
        if view_func is not None:
            app.view_functions[endpoint] = limiter.limit(scan_limit)(view_func)

    # Create SQLite tables on startup
    with app.app_context():
        db.create_all()

    # Inject system_status globally so error pages (404/500/CSRF) always render cleanly
    @app.context_processor
    def inject_global_template_context():
        return {
            "system_status": scanner.get_system_status(),
            "active_page": "",
            "page_title": "PhishGuard AI",
        }

    # Security response headers
    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' https://cdn.jsdelivr.net https://unpkg.com; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            "connect-src 'self';"
        )
        return response

    # Error handlers
    @app.errorhandler(CSRFError)
    def handle_csrf_error(exc):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Invalid or missing CSRF token. Please refresh the page."}), 400
        return render_template("error.html", code=400, message="Security token expired. Please refresh and try again."), 400

    @app.errorhandler(404)
    def handle_404(exc):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Requested resource not found."}), 404
        return render_template("error.html", code=404, message="The page you requested could not be found."), 404

    @app.errorhandler(413)
    def handle_413(exc):
        return jsonify({"error": "Request payload exceeds the maximum allowed size (64 KB)."}), 413

    @app.errorhandler(429)
    def handle_429(exc):
        return jsonify({"error": "Rate limit exceeded. Please wait a moment before scanning again."}), 429

    @app.errorhandler(500)
    def handle_500(exc):
        if request.path.startswith("/api/"):
            return jsonify({"error": "An unexpected internal server error occurred."}), 500
        return render_template("error.html", code=500, message="An unexpected server error occurred."), 500

    return app


app = create_app()

if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "1") == "1"
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_PORT", "5000"))
    app.run(host=host, port=port, debug=debug_mode)
