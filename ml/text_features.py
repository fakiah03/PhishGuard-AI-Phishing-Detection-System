"""Text preprocessing and social engineering indicator extraction for PhishGuard AI.

Supports Email Phishing Detection and Scam Message (SMS/WhatsApp) Detection.
"""

from __future__ import annotations

import re
from typing import Any

from ml.url_features import extract_url_features

URL_PATTERN = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'()]+",
    re.IGNORECASE,
)
EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CURRENCY_PATTERN = re.compile(
    r"(?:RM|MYR|USD|EUR|GBP|\$|£|€)\s?\d[\d,]*(?:\.\d{1,2})?",
    re.IGNORECASE,
)
PHONE_PATTERN = re.compile(r"(?:\+?\d{1,3}[\s-]?)?(?:\(?\d{2,4}\)?[\s-]?)\d{3,4}[\s-]?\d{3,4}")

URGENCY_PATTERNS = [
    r"\burgent\b",
    r"\bimmediately\b",
    r"\baction required\b",
    r"\bwithin 24 hours\b",
    r"\bfinal notice\b",
    r"\baccount (?:has been |will be )?(?:suspended|locked|closed|restricted|disabled)\b",
    r"\bunauthorized (?:login|access|transaction|activity)\b",
    r"\brespond (?:now|immediately|today)\b",
    r"\bexpire[sd]? (?:today|soon|in \d+)\b",
    r"\bdo not ignore\b",
    r"\blast warning\b",
]

CREDENTIAL_PATTERNS = [
    r"\bpassword\b",
    r"\blog\s?in\b",
    r"\bsign\s?in\b",
    r"\bverify your (?:account|identity|email|details)\b",
    r"\bconfirm your (?:account|identity|details|information)\b",
    r"\b(?:otp|tac|pin|passcode|security code|verification code)\b",
    r"\b(?:ssn|social security|ic number|nric)\b",
    r"\bupdate your (?:account|profile|credentials)\b",
]

FINANCIAL_PATTERNS = [
    r"\bbank account\b",
    r"\bcredit card\b",
    r"\bdebit card\b",
    r"\bcvv\b",
    r"\bwire transfer\b",
    r"\bgift card\b",
    r"\b(?:bitcoin|crypto|usdt|wallet address)\b",
    r"\bpayment (?:failed|declined|overdue|required|pending)\b",
    r"\bprocessing fee\b",
    r"\btax refund\b",
    r"\binvoice attached\b",
    r"\bbilling (?:issue|update|information)\b",
]

IMPERSONATION_PATTERNS = [
    r"\b(?:paypal|apple|microsoft|google|amazon|netflix|dhl|fedex|usps)\b",
    r"\b(?:maybank|cimb|public bank|rhb|poslaju|lhdn|pdrm|kwsp)\b",
    r"\b(?:irs|hmrc|customs|immigration|police|court summons)\b",
    r"\b(?:it support|helpdesk|security team|customer service|account team|hr department)\b",
]

SCAM_PRIZE_JOB_PATTERNS = [
    r"\bcongratulations\b",
    r"\byou (?:have )?won\b",
    r"\bclaim your (?:prize|reward|bonus|gift)\b",
    r"\bselected winner\b",
    r"\blottery\b",
    r"\bfree (?:iphone|gift|voucher|cash|bonus)\b",
    r"\bwork from home\b",
    r"\bpart[\s-]?time job\b",
    r"\bdaily (?:income|salary|commission|payout)\b",
    r"\bcontact (?:us on |via )?(?:whatsapp|telegram)\b",
    r"\beasy money\b",
]


def preprocess_text_for_ml(text: str) -> str:
    """Normalize text for TF-IDF vectorization while preserving security-relevant tokens."""
    if not text:
        return ""
    cleaned = text.strip()
    cleaned = URL_PATTERN.sub(" urltoken ", cleaned)
    cleaned = EMAIL_PATTERN.sub(" emailtoken ", cleaned)
    cleaned = CURRENCY_PATTERN.sub(" moneytoken ", cleaned)
    cleaned = PHONE_PATTERN.sub(" phonetoken ", cleaned)
    cleaned = cleaned.lower()
    cleaned = re.sub(r"[^a-z0-9\s!?$%]", " ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


def _find_matches(text: str, patterns: list[str]) -> list[str]:
    found: list[str] = []
    for pat in patterns:
        for match in re.finditer(pat, text, re.IGNORECASE):
            val = match.group(0).strip()
            if val.lower() not in {f.lower() for f in found}:
                found.append(val)
    return found


def extract_text_indicators(text: str, scan_type: str = "email") -> dict[str, Any]:
    """Extract explainable social engineering indicators from email or message text."""
    indicators: list[dict[str, str]] = []

    urls = URL_PATTERN.findall(text)
    urgency_hits = _find_matches(text, URGENCY_PATTERNS)
    credential_hits = _find_matches(text, CREDENTIAL_PATTERNS)
    financial_hits = _find_matches(text, FINANCIAL_PATTERNS)
    impersonation_hits = _find_matches(text, IMPERSONATION_PATTERNS)
    scam_hits = _find_matches(text, SCAM_PRIZE_JOB_PATTERNS)

    if urgency_hits:
        indicators.append(
            {
                "code": "URGENCY_PRESSURE",
                "severity": "high" if len(urgency_hits) >= 2 else "moderate",
                "title": "Urgent or threatening language",
                "detail": f"Detected pressure phrases ({', '.join(urgency_hits[:4])}) designed to rush victims into acting without verifying.",
            }
        )

    if credential_hits:
        indicators.append(
            {
                "code": "CREDENTIAL_REQUEST",
                "severity": "high",
                "title": "Account verification or credential request",
                "detail": f"Mentions sensitive authentication terms ({', '.join(credential_hits[:4])}). Legitimate providers never ask for passwords or OTPs via message.",
            }
        )

    if financial_hits:
        indicators.append(
            {
                "code": "FINANCIAL_REQUEST",
                "severity": "high",
                "title": "Financial or payment information request",
                "detail": f"Contains payment/financial triggers ({', '.join(financial_hits[:4])}) frequently seen in billing scams and advance-fee fraud.",
            }
        )

    if impersonation_hits:
        indicators.append(
            {
                "code": "IMPERSONATION_PATTERN",
                "severity": "moderate",
                "title": "Possible organization or authority impersonation",
                "detail": f"References well-known organizations or teams ({', '.join(impersonation_hits[:4])}). Verify directly through official apps or websites.",
            }
        )

    if scam_hits:
        indicators.append(
            {
                "code": "SCAM_LURE_PATTERN",
                "severity": "high" if scan_type == "message" else "moderate",
                "title": "Prize, job offer, or reward lure detected",
                "detail": f"Detected common scam lure phrasing ({', '.join(scam_hits[:4])}) associated with fake job offers, lottery scams, or unsolicited rewards.",
            }
        )

    suspicious_urls: list[str] = []
    for u in urls[:5]:
        u_feats = extract_url_features(u)
        if (
            u_feats["has_ip_address"] >= 1
            or u_feats["is_shortened_url"] >= 1
            or u_feats["suspicious_tld"] >= 1
            or u_feats["brand_in_non_root"] >= 1
            or u_feats["num_suspicious_keywords"] >= 2
        ):
            suspicious_urls.append(u)

    if suspicious_urls:
        indicators.append(
            {
                "code": "SUSPICIOUS_EMBEDDED_LINK",
                "severity": "high",
                "title": f"Suspicious embedded link(s) detected ({len(suspicious_urls)})",
                "detail": "One or more links inside the text exhibit phishing lexical patterns (such as shorteners, suspicious TLDs, or lookalike structure).",
            }
        )
    elif urls:
        indicators.append(
            {
                "code": "EMBEDDED_LINKS",
                "severity": "low",
                "title": f"Contains {len(urls)} external link(s)",
                "detail": "Always inspect links carefully or run them through the URL Scanner before clicking.",
            }
        )

    # Heuristic risk signal count (for explainability alongside ML probability)
    high_count = sum(1 for i in indicators if i["severity"] == "high")
    mod_count = sum(1 for i in indicators if i["severity"] == "moderate")

    return {
        "indicators": indicators,
        "embedded_urls": urls[:5],
        "suspicious_url_count": len(suspicious_urls),
        "high_signal_count": high_count,
        "moderate_signal_count": mod_count,
        "word_count": len(text.split()),
        "char_count": len(text),
    }
