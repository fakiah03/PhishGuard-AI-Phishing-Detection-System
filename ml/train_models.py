"""Reproducible machine learning training and evaluation pipeline for PhishGuard AI.

Trains and evaluates two independent models:
1. URL Phishing Classifier (lexical features -> Random Forest vs Logistic Regression)
2. Text Phishing & Scam Classifier (TF-IDF -> Random Forest vs Logistic Regression)

Prevents data leakage by deduplicating before stratified train/test splitting,
compares models on held-out test metrics, calibrates probabilities, saves artifacts
via Joblib, and writes actual evaluation metrics to models/model_metrics.json.

Usage:
    python -m ml.train_models
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from ml.text_features import preprocess_text_for_ml
from ml.url_features import URL_FEATURE_NAMES, extract_url_features, features_to_vector

BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = BASE_DIR / "datasets" / "raw"
PROCESSED_DIR = BASE_DIR / "datasets" / "processed"
MODELS_DIR = BASE_DIR / "models"

MODEL_VERSION = "1.0.0"
RANDOM_STATE = 42
MAX_URL_SAMPLES = 50000  # Stratified cap for fast, reproducible CPU training


def _evaluate_binary(y_true: np.ndarray, y_pred: np.ndarray, y_prob: np.ndarray) -> dict[str, Any]:
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }


def train_url_model() -> dict[str, Any]:
    """Load Web Page Phishing URL dataset (full URLs with paths), extract lexical features, train, calibrate, and save."""
    print("\n=== [1/2] Training URL Phishing Model ===")
    train_pq = RAW_DIR / "phishing_url_train.parquet"
    test_pq = RAW_DIR / "phishing_url_test.parquet"
    if not train_pq.exists() or not test_pq.exists():
        raise FileNotFoundError(
            "Web Page Phishing URL Dataset not found. Run `python -m ml.download_datasets` first."
        )

    df = pd.concat(
        [
            pd.read_parquet(train_pq, columns=["url", "status"]),
            pd.read_parquet(test_pq, columns=["url", "status"]),
        ],
        ignore_index=True,
    )
    raw_count = len(df)
    df = df.dropna(subset=["url", "status"]).copy()
    df["URL"] = df["url"].astype(str).str.strip()
    df = df[df["URL"].str.len() > 4]

    # Standard binary target: 1 = phishing, 0 = legitimate
    df["target"] = (df["status"].astype(str).str.strip().str.lower() == "phishing").astype(int)

    # Remove duplicates BEFORE splitting to prevent data leakage
    df["url_lower"] = df["URL"].str.lower()
    df = df.drop_duplicates(subset=["url_lower"]).drop(columns=["url_lower"]).reset_index(drop=True)
    dedup_count = len(df)

    phish_count = int((df["target"] == 1).sum())
    legit_count = int((df["target"] == 0).sum())
    print(
        f"URL dataset: raw={raw_count}, deduplicated={dedup_count} "
        f"(phishing={phish_count}, legitimate={legit_count})"
    )

    # Extract lexical features
    print("Extracting 28 lexical features from URLs...")
    X = np.array(
        [features_to_vector(extract_url_features(u)) for u in df["URL"].tolist()],
        dtype=np.float32,
    )
    y = df["target"].to_numpy(dtype=np.int32)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, stratify=y, random_state=RANDOM_STATE
    )

    candidates = {
        "Logistic Regression": Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "clf",
                    LogisticRegression(
                        max_iter=1000,
                        class_weight="balanced",
                        random_state=RANDOM_STATE,
                    ),
                ),
            ]
        ),
        "Random Forest": RandomForestClassifier(
            n_estimators=220,
            max_depth=24,
            min_samples_split=4,
            class_weight="balanced",
            n_jobs=-1,
            random_state=RANDOM_STATE,
        ),
    }

    comparison: dict[str, Any] = {}
    best_name = ""
    best_score = (-1.0, -1.0)

    for name, model in candidates.items():
        print(f"Training {name}...")
        model.fit(X_train, y_train)
        y_pred = model.predict(X_test)
        y_prob = model.predict_proba(X_test)[:, 1]
        metrics = _evaluate_binary(y_test, y_pred, y_prob)
        comparison[name] = metrics
        print(
            f"  {name}: acc={metrics['accuracy']:.4f}, prec={metrics['precision']:.4f}, "
            f"rec={metrics['recall']:.4f}, f1={metrics['f1_score']:.4f}, auc={metrics['roc_auc']:.4f}"
        )
        key = (metrics["f1_score"], metrics["roc_auc"])
        if key > best_score:
            best_score = key
            best_name = name

    print(f"Selected URL model: {best_name}. Applying sigmoid probability calibration (3-fold CV)...")
    best_base = candidates[best_name]
    calibrated = CalibratedClassifierCV(estimator=best_base, method="sigmoid", cv=3)
    calibrated.fit(X_train, y_train)

    cal_pred = calibrated.predict(X_test)
    cal_prob = calibrated.predict_proba(X_test)[:, 1]
    cal_metrics = _evaluate_binary(y_test, cal_pred, cal_prob)
    print(
        f"  Calibrated {best_name}: acc={cal_metrics['accuracy']:.4f}, prec={cal_metrics['precision']:.4f}, "
        f"rec={cal_metrics['recall']:.4f}, f1={cal_metrics['f1_score']:.4f}, auc={cal_metrics['roc_auc']:.4f}"
    )

    trained_at = datetime.now(timezone.utc).isoformat()
    bundle = {
        "model": calibrated,
        "model_name": f"Calibrated {best_name}",
        "base_model_name": best_name,
        "feature_names": URL_FEATURE_NAMES,
        "version": MODEL_VERSION,
        "trained_at": trained_at,
        "task": "url_phishing",
    }
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    model_path = MODELS_DIR / "url_phishing_model.joblib"
    joblib.dump(bundle, model_path)
    print(f"Saved URL model -> {model_path}")

    return {
        "selected_model": f"Calibrated {best_name}",
        "base_model": best_name,
        "version": MODEL_VERSION,
        "trained_at": trained_at,
        "metrics": cal_metrics,
        "model_comparison": comparison,
        "dataset": {
            "name": "Web Page Phishing Detection Dataset (Hannousse & Yahiouche / pirocheto/phishing-url)",
            "license": "CC BY 4.0",
            "raw_records": raw_count,
            "deduplicated_records": dedup_count,
            "used_records": int(len(df)),
            "train_size": int(len(X_train)),
            "test_size": int(len(X_test)),
            "class_distribution": {
                "legitimate": legit_count,
                "phishing": phish_count,
            },
        },
        "known_limitations": [
            "Analyzes static lexical URL characteristics only; does not inspect live webpage DOM, SSL certificate issuer, or DNS age.",
            "Newly registered phishing domains with clean lexical structure may score lower risk.",
            "URL shorteners hide the destination domain and require caution regardless of lexical score.",
        ],
    }


def _load_text_datasets() -> tuple[pd.DataFrame, list[dict[str, Any]]]:
    frames: list[pd.DataFrame] = []
    sources: list[dict[str, Any]] = []

    # 1. UCI SMS Spam Collection
    sms_path = RAW_DIR / "sms_spam" / "SMSSpamCollection"
    if sms_path.exists():
        sms_df = pd.read_csv(
            sms_path,
            sep="\t",
            header=None,
            names=["raw_label", "text"],
            encoding="utf-8",
            on_bad_lines="skip",
        )
        sms_df["target"] = (sms_df["raw_label"].str.strip().str.lower() == "spam").astype(int)
        sms_df["source"] = "uci_sms_spam"
        frames.append(sms_df[["text", "target", "source"]])
        sources.append(
            {
                "name": "UCI SMS Spam Collection (#228)",
                "license": "CC BY 4.0",
                "raw_records": int(len(sms_df)),
            }
        )

    # 2. Phishing Email Dataset (HuggingFace zefang-liu/phishing-email-dataset)
    email_path = RAW_DIR / "Phishing_Email.csv"
    if email_path.exists():
        email_df = pd.read_csv(email_path)
        text_col = "Email Text" if "Email Text" in email_df.columns else email_df.columns[1]
        label_col = "Email Type" if "Email Type" in email_df.columns else email_df.columns[-1]
        email_df = email_df[[text_col, label_col]].rename(
            columns={text_col: "text", label_col: "raw_label"}
        )
        email_df["target"] = (
            email_df["raw_label"].astype(str).str.strip().str.lower().str.contains("phishing")
        ).astype(int)
        email_df["source"] = "phishing_email_dataset"
        frames.append(email_df[["text", "target", "source"]])
        sources.append(
            {
                "name": "Phishing Email Dataset (HuggingFace zefang-liu/phishing-email-dataset)",
                "license": "LGPL-3.0",
                "raw_records": int(len(email_df)),
            }
        )

    if not frames:
        raise FileNotFoundError(
            "No text phishing/scam datasets found. Run `python -m ml.download_datasets` first."
        )

    combined = pd.concat(frames, ignore_index=True)
    return combined, sources


def train_text_model() -> dict[str, Any]:
    """Load Email Phishing + SMS Spam datasets, preprocess, train TF-IDF models, calibrate, save."""
    print("\n=== [2/2] Training Text Phishing & Scam Model (Email + SMS) ===")
    df, sources = _load_text_datasets()
    raw_count = len(df)

    df = df.dropna(subset=["text", "target"]).copy()
    df["text"] = df["text"].astype(str)
    df["clean_text"] = df["text"].map(preprocess_text_for_ml)
    df = df[df["clean_text"].str.len() >= 10]

    # Deduplicate on normalized text BEFORE splitting to prevent data leakage
    df = df.drop_duplicates(subset=["clean_text"]).reset_index(drop=True)
    dedup_count = len(df)

    phish_count = int((df["target"] == 1).sum())
    legit_count = int((df["target"] == 0).sum())
    print(
        f"Text dataset: raw={raw_count}, deduplicated={dedup_count} "
        f"(phishing/scam={phish_count}, legitimate={legit_count})"
    )

    X_train_text, X_test_text, y_train, y_test = train_test_split(
        df["clean_text"].to_numpy(),
        df["target"].to_numpy(dtype=np.int32),
        test_size=0.20,
        stratify=df["target"].to_numpy(dtype=np.int32),
        random_state=RANDOM_STATE,
    )

    vectorizer = TfidfVectorizer(
        max_features=20000,
        ngram_range=(1, 2),
        sublinear_tf=True,
        min_df=2,
        stop_words="english",
    )
    X_train = vectorizer.fit_transform(X_train_text)
    X_test = vectorizer.transform(X_test_text)

    candidates = {
        "Logistic Regression (TF-IDF)": LogisticRegression(
            C=2.0,
            max_iter=1000,
            class_weight="balanced",
            random_state=RANDOM_STATE,
        ),
        "Random Forest (TF-IDF)": RandomForestClassifier(
            n_estimators=140,
            max_depth=40,
            min_samples_split=4,
            class_weight="balanced",
            n_jobs=-1,
            random_state=RANDOM_STATE,
        ),
    }

    comparison: dict[str, Any] = {}
    best_name = ""
    best_score = (-1.0, -1.0)

    for name, clf in candidates.items():
        print(f"Training {name}...")
        clf.fit(X_train, y_train)
        y_pred = clf.predict(X_test)
        y_prob = clf.predict_proba(X_test)[:, 1]
        metrics = _evaluate_binary(y_test, y_pred, y_prob)
        comparison[name] = metrics
        print(
            f"  {name}: acc={metrics['accuracy']:.4f}, prec={metrics['precision']:.4f}, "
            f"rec={metrics['recall']:.4f}, f1={metrics['f1_score']:.4f}, auc={metrics['roc_auc']:.4f}"
        )
        key = (metrics["f1_score"], metrics["roc_auc"])
        if key > best_score:
            best_score = key
            best_name = name

    print(f"Selected Text model: {best_name}. Applying sigmoid probability calibration (3-fold CV)...")
    calibrated = CalibratedClassifierCV(estimator=candidates[best_name], method="sigmoid", cv=3)
    calibrated.fit(X_train, y_train)

    cal_pred = calibrated.predict(X_test)
    cal_prob = calibrated.predict_proba(X_test)[:, 1]
    cal_metrics = _evaluate_binary(y_test, cal_pred, cal_prob)
    print(
        f"  Calibrated {best_name}: acc={cal_metrics['accuracy']:.4f}, prec={cal_metrics['precision']:.4f}, "
        f"rec={cal_metrics['recall']:.4f}, f1={cal_metrics['f1_score']:.4f}, auc={cal_metrics['roc_auc']:.4f}"
    )

    trained_at = datetime.now(timezone.utc).isoformat()
    full_pipeline = Pipeline([("tfidf", vectorizer), ("clf", calibrated)])
    bundle = {
        "model": full_pipeline,
        "model_name": f"Calibrated {best_name}",
        "base_model_name": best_name,
        "version": MODEL_VERSION,
        "trained_at": trained_at,
        "task": "text_phishing_scam",
        "supported_languages": ["English"],
    }
    model_path = MODELS_DIR / "text_phishing_model.joblib"
    joblib.dump(bundle, model_path)
    print(f"Saved Text model -> {model_path}")

    return {
        "selected_model": f"Calibrated {best_name}",
        "base_model": best_name,
        "version": MODEL_VERSION,
        "trained_at": trained_at,
        "metrics": cal_metrics,
        "model_comparison": comparison,
        "dataset": {
            "name": "Combined Phishing Email + UCI SMS Spam Collection",
            "sources": sources,
            "raw_records": raw_count,
            "deduplicated_records": dedup_count,
            "used_records": dedup_count,
            "train_size": int(len(X_train_text)),
            "test_size": int(len(X_test_text)),
            "class_distribution": {
                "legitimate": legit_count,
                "phishing_or_scam": phish_count,
            },
        },
        "known_limitations": [
            "Trained primarily on English-language emails and SMS messages; Malay or other languages are not yet supported until labeled training data is added.",
            "Highly tailored spear-phishing messages without typical scam vocabulary may receive lower probability scores.",
            "Marketing newsletters with urgent promotions can occasionally trigger moderate-risk warnings.",
        ],
    }


def _run_unseen_smoke_tests() -> None:
    print("\n=== Unseen Sample Sanity Check ===")
    url_bundle = joblib.load(MODELS_DIR / "url_phishing_model.joblib")
    text_bundle = joblib.load(MODELS_DIR / "text_phishing_model.joblib")

    sample_urls = [
        "https://www.github.com/openai/openai-python",
        "http://192.168.1.45/paypal-verify/login.php?account=suspended",
        "http://secure-apple-id-verification.xyz/update/confirm-password",
    ]
    for u in sample_urls:
        vec = np.array([features_to_vector(extract_url_features(u))], dtype=np.float32)
        prob = float(url_bundle["model"].predict_proba(vec)[0, 1])
        print(f"  URL: {u} -> phishing_prob={prob:.3f}")

    sample_texts = [
        "Hi team, please find attached the meeting notes from Tuesday's sprint planning.",
        "URGENT: Your bank account has been suspended! Click http://bit.ly/verify-now and enter your password and OTP within 24 hours.",
        "Congratulations! You have won a $1,000 gift card. Reply with your bank account details to claim your prize now.",
    ]
    for t in sample_texts:
        clean = preprocess_text_for_ml(t)
        prob = float(text_bundle["model"].predict_proba([clean])[0, 1])
        print(f"  TEXT: {t[:65]}... -> phishing_prob={prob:.3f}")


def main() -> None:
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    url_report = train_url_model()
    text_report = train_text_model()

    metrics_payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model_version": MODEL_VERSION,
        "url_model": url_report,
        "text_model": text_report,
    }
    metrics_path = MODELS_DIR / "model_metrics.json"
    with open(metrics_path, "w", encoding="utf-8") as f:
        json.dump(metrics_payload, f, indent=2)
    print(f"\nWrote evaluation report -> {metrics_path}")

    _run_unseen_smoke_tests()


if __name__ == "__main__":
    main()
