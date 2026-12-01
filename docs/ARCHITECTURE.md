# PhishGuard AI — System Architecture & Technical Design

## 1. High-Level Architecture

PhishGuard AI is structured as a modular three-tier web application with an offline, reproducible machine learning training pipeline:

```mermaid
flowchart LR
    U[User Browser<br/>HTML5 / CSS3 / JS / Chart.js] -->|HTTPS/HTTP + CSRF| F[Flask Web Server<br/>routes/pages.py & routes/api.py]
    F -->|Validate & Sanitize| S[Scanner Service<br/>services/scanner.py]
    S -->|Static Lexical Extraction| UF[URL Features<br/>ml/url_features.py]
    S -->|NLP Preprocessing| TF[Text Features<br/>ml/text_features.py]
    UF --> UM[(url_phishing_model.joblib)]
    TF --> TM[(text_phishing_model.joblib)]
    F -->|Parameterized ORM| DB[(SQLite Database<br/>instance/phishguard.db)]
```

## 2. Database Schema (`services/database.py`)

### `scan_records`
| Column | Type | Notes |
| --- | --- | --- |
| `id` | `INTEGER PRIMARY KEY` | Auto-increment scan ID |
| `scan_type` | `VARCHAR(20)` | `url`, `email`, or `message` (indexed) |
| `input_preview` | `VARCHAR(255)` | Truncated URL or privacy-redacted preview for emails/messages |
| `content_hash` | `VARCHAR(64)` | SHA-256 hex digest of submitted content (indexed) |
| `prediction_label` | `VARCHAR(60)` | Probabilistic ML prediction label |
| `phishing_probability` | `FLOAT` | Calibrated probability in `[0.0, 1.0]` |
| `risk_score` | `INTEGER` | Normalized `0–100` score |
| `risk_level` | `VARCHAR(20)` | `Low`, `Moderate`, or `High` (indexed) |
| `indicators_json` | `TEXT` | JSON array of detected warning indicators |
| `features_json` | `TEXT` | JSON object of extracted non-sensitive features |
| `recommendations_json` | `TEXT` | JSON array of defensive recommendations |
| `explanation_summary` | `TEXT` | Human-readable analysis summary |
| `model_name` | `VARCHAR(100)` | Trained classifier name |
| `model_version` | `VARCHAR(30)` | Semantic model version |
| `created_at` | `DATETIME (UTC)` | Scan timestamp (indexed) |

### `app_settings`
| Column | Type | Notes |
| --- | --- | --- |
| `key` | `VARCHAR(64) PRIMARY KEY` | Setting key (`store_raw_content`, thresholds) |
| `value` | `VARCHAR(255)` | String-encoded setting value |
| `updated_at` | `DATETIME (UTC)` | Last updated timestamp |

## 3. Security Architecture

1. **Zero Network Egress During Scanning**: The URL scanner operates purely on lexical strings and never opens sockets, resolves DNS, or fetches submitted links.
2. **Privacy by Default**: Raw email and message bodies are redacted before persistence unless explicitly opted in via Settings.
3. **Defense-in-Depth Web Controls**:
   - `Flask-WTF` CSRF protection on all state-changing API calls (`X-CSRFToken` header).
   - `Flask-Limiter` rate limiting (`30 per minute` on scan endpoints).
   - `MAX_CONTENT_LENGTH` request cap (`64 KB`).
   - Parameterized SQLAlchemy queries (prevents SQL injection).
   - Strict HTML escaping in Jinja2 templates and `escapeHtml()` in JavaScript (prevents XSS).
   - CSV formula injection neutralization on `/api/scans/export`.
   - Security HTTP headers (`Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`).
