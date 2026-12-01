"""Download publicly available, open-licensed datasets for PhishGuard AI.

Datasets downloaded:
1. PhiUSIIL Phishing URL Dataset (UCI ML Repository #967, CC BY 4.0)
2. SMS Spam Collection Dataset (UCI ML Repository #228, CC BY 4.0)
3. Phishing Email Dataset (HuggingFace zefang-liu/phishing-email-dataset, LGPL-3.0)

Usage:
    python -m ml.download_datasets
"""

from __future__ import annotations

import zipfile
from pathlib import Path

import requests

BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = BASE_DIR / "datasets" / "raw"

DATASETS = [
    {
        "name": "Web Page Phishing Detection URL Dataset (pirocheto/phishing-url train, CC BY 4.0)",
        "url": "https://huggingface.co/datasets/pirocheto/phishing-url/resolve/main/data/train.parquet",
        "filename": "phishing_url_train.parquet",
        "extract_dir": None,
        "license": "CC BY 4.0",
    },
    {
        "name": "Web Page Phishing Detection URL Dataset (pirocheto/phishing-url test, CC BY 4.0)",
        "url": "https://huggingface.co/datasets/pirocheto/phishing-url/resolve/main/data/test.parquet",
        "filename": "phishing_url_test.parquet",
        "extract_dir": None,
        "license": "CC BY 4.0",
    },
    {
        "name": "SMS Spam Collection Dataset (UCI #228)",
        "url": "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip",
        "filename": "sms_spam_collection.zip",
        "extract_dir": "sms_spam",
        "license": "CC BY 4.0",
    },
    {
        "name": "Phishing Email Dataset (HuggingFace zefang-liu/phishing-email-dataset)",
        "url": "https://huggingface.co/datasets/zefang-liu/phishing-email-dataset/resolve/main/Phishing_Email.csv",
        "filename": "Phishing_Email.csv",
        "extract_dir": None,
        "license": "LGPL-3.0",
    },
]


def download_file(url: str, destination: Path, timeout: int = 120) -> None:
    """Stream-download a file with basic error checking."""
    print(f"Downloading {url} -> {destination.name} ...")
    with requests.get(url, stream=True, timeout=timeout) as resp:
        resp.raise_for_status()
        destination.parent.mkdir(parents=True, exist_ok=True)
        total = 0
        with open(destination, "wb") as f:
            for chunk in resp.iter_content(chunk_size=65536):
                if chunk:
                    f.write(chunk)
                    total += len(chunk)
    print(f"  Saved {destination.name} ({total / (1024 * 1024):.2f} MB)")


def main() -> None:
    RAW_DIR.mkdir(parents=True, exist_ok=True)

    for ds in DATASETS:
        dest = RAW_DIR / ds["filename"]
        extract_dir = RAW_DIR / ds["extract_dir"] if ds["extract_dir"] else None

        if extract_dir and extract_dir.exists() and any(extract_dir.iterdir()):
            print(f"[SKIP] {ds['name']} already extracted at {extract_dir}")
            continue
        if not extract_dir and dest.exists() and dest.stat().st_size > 1000:
            print(f"[SKIP] {ds['name']} already downloaded at {dest}")
            continue

        try:
            if not dest.exists():
                download_file(ds["url"], dest)

            if extract_dir and dest.suffix == ".zip":
                extract_dir.mkdir(parents=True, exist_ok=True)
                with zipfile.ZipFile(dest, "r") as zf:
                    zf.extractall(extract_dir)
                print(f"  Extracted to {extract_dir}")
        except Exception as exc:
            print(f"[ERROR] Failed to obtain {ds['name']}: {exc}")
            if dest.exists() and dest.stat().st_size == 0:
                dest.unlink()

    print("\nDataset download step completed.")


if __name__ == "__main__":
    main()
