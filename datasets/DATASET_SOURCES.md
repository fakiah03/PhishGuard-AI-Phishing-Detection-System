# Dataset Sources & Licensing

PhishGuard AI trains its machine learning models exclusively on publicly available, legitimately licensed datasets. No synthetic or fabricated labels are used.

## 1. URL Phishing Model

- **Dataset**: Web Page Phishing Detection Dataset (Hannousse & Yahiouche, 2021 — hosted at `pirocheto/phishing-url`)
- **URL**: `https://huggingface.co/datasets/pirocheto/phishing-url`
- **License**: Creative Commons Attribution 4.0 International (CC BY 4.0)
- **Why this dataset?**: Unlike homepage-only URL datasets (where legitimate URLs lack paths, causing models to overfit on path length), this dataset includes balanced full-path URLs and mixed HTTP/HTTPS schemes across both legitimate and phishing classes, yielding far better real-world generalization.
- **Usage**: 28 lexical features extracted statically from the URL string. Exact duplicates are removed prior to stratified 80/20 train/test splitting to prevent data leakage.

## 2. Email Phishing & Scam Message Model

### A. UCI SMS Spam Collection (#228)
- **URL**: `https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip`
- **Authors**: Tiago A. Almeida, José María Gómez Hidalgo, Akebo Yamakami (2011/2013)
- **License**: Creative Commons Attribution 4.0 International (CC BY 4.0)
- **Usage**: Real-world labeled SMS spam/scam vs. legitimate (`ham`) messages.

### B. Phishing Email Dataset
- **URL**: `https://huggingface.co/datasets/zefang-liu/phishing-email-dataset`
- **License**: GNU Lesser General Public License v3.0 (LGPL-3.0)
- **Usage**: Real-world labeled phishing emails vs. safe emails compiled from public email corpora (Enron, SpamAssassin, Nazario, Ling-Spam).

## Language Scope Note

The text classification model is trained on English-language datasets. Bahasa Melayu (Malay) scam detection is intentionally not enabled in the ML classifier until a verified, open-licensed labeled Malay scam dataset is incorporated.
