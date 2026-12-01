<p align="center">
  <img src="static/img/logo.svg" alt="PhishGuard AI Logo" width="72" height="72" />
</p>

<h1 align="center">PhishGuard AI</h1>
<p align="center">
  <strong>Intelligent Phishing Detection &amp; Explainable Security Analysis Platform</strong>
</p>

<p align="center">
  <img alt="Python 3.11+" src="https://img.shields.io/badge/Python-3.11%2B-3B82F6?style=flat-square" />
  <img alt="Flask" src="https://img.shields.io/badge/Backend-Flask%20REST%20API-06B6D4?style=flat-square" />
  <img alt="Scikit-learn" src="https://img.shields.io/badge/ML-Scikit--learn-22C55E?style=flat-square" />
  <img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-94A3B8?style=flat-square" />
</p>

---

## Project Overview

**PhishGuard AI** is a defensive cybersecurity and machine learning web application that helps users inspect suspicious **URLs**, **emails**, and **SMS/WhatsApp scam messages** locally—without requiring paid third-party AI APIs and without automatically visiting suspicious links.

Every scan produces a calibrated phishing probability, a `0–100` risk score (`Low`, `Moderate`, or `High`), explainable warning indicators, extracted features, and actionable defensive recommendations persisted to a local SQLite database.

---

## Problem Statement

Phishing and social engineering remain the leading entry vector for credential theft, financial fraud, and account compromise. Everyday users often struggle to spot subtle lexical tricks in URLs (such as lookalike subdomains, IP hosts, or HTTPS phishing pages) or psychological manipulation in emails and text messages. PhishGuard AI bridges this gap by combining trained, calibrated machine learning classifiers with clear, human-readable explanations.

---

## Core Features

- **Security Operations Overview Dashboard**: Real-time KPI metrics from SQLite (total scans, potential threats, low/high-risk counts), 7-day scanning trend chart, threat distribution doughnut chart, recent scan activity, model evaluation summary, and security awareness tips.
- **URL Phishing Scanner**: Static lexical analysis of 28 URL characteristics (length, subdomain depth, IP hosts, suspicious keywords, special characters, percent-encoding, HTTPS status, URL shorteners, suspicious TLDs, Punycode, hostname entropy, brand impersonation). Never visits submitted URLs and never treats HTTPS alone as proof of safety.
- **Email Phishing Detector**: TF-IDF + calibrated NLP classification combined with social engineering indicators (urgency, credential requests, financial requests, impersonation patterns, embedded suspicious links).
- **Scam Message Detector**: Analyzes English SMS, WhatsApp, and chat messages for fake job offers, prize/lottery scams, verification traps, and payment lures.
- **Detailed Scan Results**: Displays risk score (`0–100`), risk level, calibrated probability, detected warning indicators, feature breakdown, and defensive recommendations while clearly distinguishing probabilistic predictions from confirmed threats.
- **Scan History & CSV Export**: Search, filter by scan type, risk level, and date range, inspect full reports, delete records, and export formula-safe CSV files. Raw email/message bodies are redacted by default.
- **Threat Intelligence & Awareness**: Educational hub covering phishing concepts, social engineering tactics, identification tips, personal data protection, and post-click incident response.
- **Model Performance Page**: Transparent display of actual held-out test metrics, confusion matrices, dataset class distributions, algorithm comparisons, training date, model version, and known limitations.
- **Settings & Privacy Controls**: Configurable privacy redaction toggle and risk classification thresholds.

---

## Technology Stack

| Layer | Technologies |
| --- | --- |
| **Frontend** | HTML5, CSS3 (Dark Navy SaaS theme + Light mode toggle), Vanilla JavaScript, Chart.js, Lucide Icons |
| **Backend** | Python 3.13, Flask, Flask-SQLAlchemy, Flask-WTF (CSRF), Flask-Limiter (Rate Limiting), REST API |
| **Machine Learning** | Scikit-learn (Random Forest, Logistic Regression, TF-IDF Vectorizer, `CalibratedClassifierCV`), Pandas, NumPy, Joblib |
| **Database** | SQLite via SQLAlchemy ORM |
| **Testing** | Pytest |

---

## System Architecture

```mermaid
flowchart LR
    U[Browser UI<br/>HTML5 / CSS3 / JS / Chart.js] -->|HTTP + CSRF Token| F[Flask Application<br/>routes/pages.py & routes/api.py]
    F -->|Input Validation| S[PhishGuardScanner<br/>services/scanner.py]
    S -->|28 Lexical Features| UF[ml/url_features.py]
    S -->|NLP Preprocessing| TF[ml/text_features.py]
    UF --> UM[(url_phishing_model.joblib)]
    TF --> TM[(text_phishing_model.joblib)]
    F -->|SQLAlchemy ORM| DB[(SQLite<br/>instance/phishguard.db)]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full database schema and security design.

---

## Machine Learning Workflow

1. **Dataset Acquisition** (`ml/download_datasets.py`): Downloads publicly available, open-licensed datasets.
2. **Cleaning & Leakage Prevention** (`ml/train_models.py`): Normalizes inputs and removes exact duplicates **before** stratified 80/20 train/test splitting.
3. **Feature Extraction**:
   - **URL Model**: 28 purely static lexical features (`ml/url_features.py`).
   - **Text Model**: Normalized text + unigram/bigram `TfidfVectorizer` (`max_features=20000`, `sublinear_tf=True`).
4. **Model Comparison & Selection**: Evaluates Logistic Regression and Random Forest on the held-out test set and selects the stronger performer by F1-score / ROC-AUC.
5. **Probability Calibration**: Applies 3-fold sigmoid `CalibratedClassifierCV` so risk scores reflect well-calibrated probabilities.
6. **Persistence & Evaluation**: Saves Joblib bundles to `models/` and writes real evaluation metrics to `models/model_metrics.json`.

---

## Dataset Sources

Full attribution and licensing details are documented in [datasets/DATASET_SOURCES.md](datasets/DATASET_SOURCES.md).

| Model | Dataset | License | Deduplicated Records |
| --- | --- | --- | ---: |
| **URL Classifier** | Web Page Phishing Detection Dataset (Hannousse & Yahiouche / `pirocheto/phishing-url`) | CC BY 4.0 | 11,427 (5,715 legit / 5,712 phishing) |
| **Text Classifier** | UCI SMS Spam Collection (#228) + Phishing Email Dataset (`zefang-liu/phishing-email-dataset`) | CC BY 4.0 / LGPL-3.0 | 22,487 (15,425 legit / 7,062 phishing/scam) |

---

## Actual Model Evaluation Results

Metrics below were produced directly by `python -m ml.train_models` on held-out 20% stratified test splits (Model Version `1.0.0`, trained `2026-12-01 UTC`):

### 1. URL Phishing Classifier (`Calibrated Random Forest`)

| Model | Accuracy | Precision | Recall | F1-Score | ROC-AUC |
| --- | ---: | ---: | ---: | ---: | ---: |
| Logistic Regression (baseline) | 82.85% | 87.36% | 76.82% | 81.75% | 0.9108 |
| Random Forest | 89.55% | 89.79% | 89.24% | 89.51% | 0.9606 |
| **Calibrated Random Forest (Selected)** | **89.33%** | **89.74%** | **88.80%** | **89.27%** | **0.9606** |

- **Held-out Confusion Matrix (`n = 2,286`)**: `TN = 1,027`, `FP = 116`, `FN = 128`, `TP = 1,015`.

### 2. Email & Scam Message Classifier (`Calibrated Logistic Regression (TF-IDF)`)

| Model | Accuracy | Precision | Recall | F1-Score | ROC-AUC |
| --- | ---: | ---: | ---: | ---: | ---: |
| Random Forest (TF-IDF) | 95.86% | 96.16% | 90.45% | 93.22% | 0.9892 |
| Logistic Regression (TF-IDF) | 97.24% | 95.23% | 96.04% | 95.63% | 0.9949 |
| **Calibrated Logistic Regression (Selected)** | **97.04%** | **95.91%** | **94.62%** | **95.26%** | **0.9945** |

- **Held-out Confusion Matrix (`n = 4,498`)**: `TN = 3,028`, `FP = 57`, `FN = 76`, `TP = 1,337`.

---

## Installation & Setup (Windows / VS Code)

```powershell
# 1. Clone or open the project folder in VS Code
cd phishguard-ai

# 2. Create and activate a Python virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r requirements.txt

# 4. Copy environment configuration
Copy-Item .env.example .env
```

---

## Model Training Instructions

```powershell
# 1. Download open-licensed public datasets
python -m ml.download_datasets

# 2. Train, compare, calibrate, and evaluate both ML models
python -m ml.train_models
```

---

## Running the Application & Tests

```powershell
# Run the Flask development server
python app.py
# Open http://127.0.0.1:5000 in your browser

# Run the Pytest suite
pytest -v
```

---

## API Documentation

All state-changing endpoints (`POST`, `PUT`, `DELETE`) require the `X-CSRFToken` header when CSRF protection is enabled.

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/status` | System & ML model readiness status |
| `GET` | `/api/dashboard` | Real-time KPI stats, 7-day trends, distribution, and recent scans |
| `POST` | `/api/scan/url` | Analyze a URL (`{"url": "https://..."}`) |
| `POST` | `/api/scan/email` | Analyze an email (`{"subject": "...", "content": "..."}`) |
| `POST` | `/api/scan/message` | Analyze an SMS/chat message (`{"content": "..."}`) |
| `GET` | `/api/scans` | List/filter scan history (`q`, `scan_type`, `risk_level`, `date_from`, `date_to`) |
| `GET` | `/api/scans/<id>` | Retrieve a single scan record |
| `DELETE` | `/api/scans/<id>` | Delete a scan record |
| `GET` | `/api/scans/export` | Export filtered scan history as CSV |
| `GET` | `/api/metrics` | Retrieve actual model evaluation metrics |
| `GET` / `PUT` | `/api/settings` | Read or update privacy and risk threshold settings |

---

## Application Screenshots

![PhishGuard AI Security Operations Overview](screenshots/overview.png)

---

## Security Considerations

- **No Automatic URL Visits**: Submitted URLs are inspected strictly via static lexical analysis.
- **Privacy by Default**: Raw email and message content is redacted before saving to SQLite (only word count and SHA-256 hash are persisted unless opted in).
- **Web Hardening**: CSRF protection (`Flask-WTF`), rate limiting (`Flask-Limiter`), 64 KB payload limit, parameterized SQLAlchemy queries, XSS HTML escaping, CSV formula-injection neutralization, and strict CSP/security headers.

---

## Known Limitations

- The URL classifier relies on static lexical features only and does not query live DNS age, WHOIS records, or webpage DOM content.
- The text classifier is trained on English datasets; Bahasa Melayu and other languages are not yet supported until verified labeled datasets are integrated.
- Machine learning outputs are probabilistic estimates and **never guarantee** that a low-risk URL or message is completely safe.

---

## Future Improvements

- Add Bahasa Melayu (Malay) scam detection once a verified open-licensed labeled Malay scam dataset is curated.
- Add optional offline WHOIS / domain-age enrichment behind explicit user opt-in.
- Add browser extension integration for instant link inspection.
- Add multi-user authentication and role-based access control for team SOC deployments.

---

## License

This project is licensed under the **MIT License** — see [LICENSE](LICENSE) for details.
