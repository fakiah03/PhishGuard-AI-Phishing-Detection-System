"""Lexical URL feature extraction and explainability for PhishGuard AI.

IMPORTANT SECURITY PRINCIPLE:
This module performs purely static lexical analysis on the URL string.
It NEVER performs DNS lookups, HTTP requests, or automatic visits to user-submitted URLs.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from typing import Any
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "secure",
    "account",
    "update",
    "banking",
    "bank",
    "confirm",
    "password",
    "credential",
    "wallet",
    "support",
    "billing",
    "suspended",
    "unlock",
    "urgent",
    "alert",
    "recover",
    "authenticate",
    "webscr",
    "cmd=",
    "bonus",
    "claim",
    "prize",
    "free-gift",
)

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "tiny.cc",
    "rb.gy",
    "shorturl.at",
    "bit.do",
    "v.gd",
    "s.id",
    "adf.ly",
}

SUSPICIOUS_TLDS = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "xyz",
    "top",
    "click",
    "work",
    "zip",
    "mov",
    "pw",
    "buzz",
    "icu",
    "rest",
    "fit",
    "loan",
    "men",
    "date",
    "wang",
    "surf",
    "cfd",
    "sbs",
}

IMPERSONATED_BRANDS = (
    "paypal",
    "apple",
    "icloud",
    "google",
    "microsoft",
    "office365",
    "outlook",
    "amazon",
    "netflix",
    "facebook",
    "instagram",
    "whatsapp",
    "dhl",
    "fedex",
    "usps",
    "chase",
    "wellsfargo",
    "citibank",
    "hsbc",
    "maybank",
    "cimb",
    "rhb",
    "publicbank",
    "poslaju",
    "shopee",
    "lazada",
    "binance",
    "coinbase",
    "dropbox",
)

URL_FEATURE_NAMES: list[str] = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "num_subdomains",
    "has_ip_address",
    "num_suspicious_keywords",
    "num_dots",
    "num_hyphens_host",
    "num_hyphens_url",
    "num_at_symbol",
    "num_question_marks",
    "num_ampersands",
    "num_equals",
    "num_slashes",
    "num_underscores",
    "num_percent_encoded",
    "is_https",
    "is_shortened_url",
    "suspicious_tld",
    "digit_ratio",
    "hostname_digit_ratio",
    "has_double_slash_redirect",
    "has_punycode",
    "has_nonstandard_port",
    "hostname_entropy",
    "brand_in_non_root",
    "path_depth",
]

_PERCENT_ENCODING_RE = re.compile(r"%[0-9a-fA-F]{2}")
_HEX_IP_RE = re.compile(r"^0x[0-9a-fA-F]+$")
_MULTI_PART_TLDS = {
    "co.uk",
    "org.uk",
    "gov.uk",
    "ac.uk",
    "com.my",
    "net.my",
    "org.my",
    "gov.my",
    "edu.my",
    "com.sg",
    "com.au",
    "co.jp",
    "co.in",
    "com.br",
}


def normalize_url_input(raw_url: str) -> str:
    """Trim whitespace and ensure a scheme exists for consistent parsing."""
    cleaned = raw_url.strip()
    if not cleaned:
        return ""
    if "://" not in cleaned:
        return f"http://{cleaned}"
    return cleaned


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_ip_hostname(hostname: str) -> bool:
    if not hostname:
        return False
    host = hostname.strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    # Check integer or hex-encoded IPv4 tricks (e.g., 0x7f000001 or 2130706433)
    if host.isdigit() and len(host) >= 8:
        return True
    if _HEX_IP_RE.match(host):
        return True
    return False


def _split_domain_parts(hostname: str) -> tuple[str, str, str]:
    """Return (subdomain, registrable_domain_label, tld) using lightweight lexical rules."""
    host = hostname.lower().rstrip(".")
    if not host or _is_ip_hostname(host):
        return "", host, ""

    parts = [p for p in host.split(".") if p]
    if len(parts) < 2:
        return "", host, ""

    last_two = ".".join(parts[-2:])
    if last_two in _MULTI_PART_TLDS and len(parts) >= 3:
        tld = last_two
        domain_label = parts[-3]
        subdomain = ".".join(parts[:-3])
    else:
        tld = parts[-1]
        domain_label = parts[-2]
        subdomain = ".".join(parts[:-2])

    return subdomain, domain_label, tld


def extract_url_features(raw_url: str) -> dict[str, float]:
    """Extract numeric lexical features from a URL string without network access."""
    url = normalize_url_input(raw_url)
    parsed = urlparse(url)

    scheme = (parsed.scheme or "").lower()
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    lower_url = url.lower()

    subdomain, domain_label, tld = _split_domain_parts(hostname)
    subdomain_labels = [s for s in subdomain.split(".") if s and s != "www"]
    num_subdomains = len(subdomain_labels)

    has_ip = 1 if _is_ip_hostname(hostname) else 0
    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in lower_url]
    num_percent_encoded = len(_PERCENT_ENCODING_RE.findall(url))

    # Strip scheme when checking for extra '//' redirects
    after_scheme = url.split("://", 1)[1] if "://" in url else url
    has_double_slash_redirect = 1 if "//" in after_scheme else 0

    registrable_domain = f"{domain_label}.{tld}" if tld else hostname
    is_shortened = 1 if (hostname in URL_SHORTENERS or registrable_domain in URL_SHORTENERS) else 0

    tld_leaf = tld.split(".")[-1] if tld else ""
    suspicious_tld = 1 if tld_leaf in SUSPICIOUS_TLDS else 0

    url_len = len(url)
    host_len = len(hostname)
    digit_ratio = (sum(c.isdigit() for c in url) / url_len) if url_len > 0 else 0.0
    host_digit_ratio = (sum(c.isdigit() for c in hostname) / host_len) if host_len > 0 else 0.0

    has_punycode = 1 if "xn--" in hostname else 0

    has_nonstandard_port = 0
    try:
        if parsed.port is not None and parsed.port not in (80, 443):
            has_nonstandard_port = 1
    except ValueError:
        has_nonstandard_port = 1

    # Brand impersonation check: brand name appears in subdomain or path, not the root domain
    non_root_text = f"{subdomain} {path} {query}".lower()
    brand_in_non_root = 0
    for brand in IMPERSONATED_BRANDS:
        if brand in non_root_text and brand not in domain_label:
            brand_in_non_root = 1
            break

    path_segments = [seg for seg in path.split("/") if seg]

    return {
        "url_length": float(url_len),
        "hostname_length": float(host_len),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "num_subdomains": float(num_subdomains),
        "has_ip_address": float(has_ip),
        "num_suspicious_keywords": float(len(matched_keywords)),
        "num_dots": float(url.count(".")),
        "num_hyphens_host": float(hostname.count("-")),
        "num_hyphens_url": float(url.count("-")),
        "num_at_symbol": float(url.count("@")),
        "num_question_marks": float(url.count("?")),
        "num_ampersands": float(url.count("&")),
        "num_equals": float(url.count("=")),
        "num_slashes": float(url.count("/")),
        "num_underscores": float(url.count("_")),
        "num_percent_encoded": float(num_percent_encoded),
        "is_https": 1.0 if scheme == "https" else 0.0,
        "is_shortened_url": float(is_shortened),
        "suspicious_tld": float(suspicious_tld),
        "digit_ratio": round(digit_ratio, 4),
        "hostname_digit_ratio": round(host_digit_ratio, 4),
        "has_double_slash_redirect": float(has_double_slash_redirect),
        "has_punycode": float(has_punycode),
        "has_nonstandard_port": float(has_nonstandard_port),
        "hostname_entropy": round(_shannon_entropy(hostname), 4),
        "brand_in_non_root": float(brand_in_non_root),
        "path_depth": float(len(path_segments)),
    }


def features_to_vector(features: dict[str, float]) -> list[float]:
    """Convert extracted feature dict into an ordered numeric list matching URL_FEATURE_NAMES."""
    return [float(features[name]) for name in URL_FEATURE_NAMES]


def explain_url_features(raw_url: str, features: dict[str, float]) -> dict[str, Any]:
    """Generate human-readable warning indicators, explanations, and security recommendations."""
    url = normalize_url_input(raw_url)
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    lower_url = url.lower()

    indicators: list[dict[str, str]] = []

    if features["has_ip_address"] >= 1:
        indicators.append(
            {
                "code": "IP_ADDRESS_HOST",
                "severity": "high",
                "title": "Raw IP address used instead of domain",
                "detail": "Legitimate organizations rarely ask users to sign in via raw IP addresses. Attackers use them to evade domain reputation checks.",
            }
        )

    if features["brand_in_non_root"] >= 1:
        indicators.append(
            {
                "code": "BRAND_IMPERSONATION",
                "severity": "high",
                "title": "Known brand name outside root domain",
                "detail": "A recognized brand appears in the subdomain or URL path rather than the actual registered domain, a common lookalike phishing pattern.",
            }
        )

    if features["num_at_symbol"] >= 1:
        indicators.append(
            {
                "code": "AT_SYMBOL_OBFUSCATION",
                "severity": "high",
                "title": "Contains '@' symbol in URL",
                "detail": "Browsers ignore everything before the '@' symbol in a URL authority, allowing attackers to disguise the true destination.",
            }
        )

    if features["has_punycode"] >= 1:
        indicators.append(
            {
                "code": "PUNYCODE_HOMOGRAPH",
                "severity": "high",
                "title": "Punycode (xn--) internationalized domain detected",
                "detail": "Punycode domains can be used in homograph attacks to visually mimic trusted domain names.",
            }
        )

    if features["is_shortened_url"] >= 1:
        indicators.append(
            {
                "code": "URL_SHORTENER",
                "severity": "moderate",
                "title": "URL shortening service detected",
                "detail": "Shortened links obscure the final destination and are frequently used in phishing campaigns to hide malicious domains.",
            }
        )

    if features["suspicious_tld"] >= 1:
        indicators.append(
            {
                "code": "SUSPICIOUS_TLD",
                "severity": "moderate",
                "title": "High-risk top-level domain (TLD)",
                "detail": "This TLD is disproportionately associated with disposable or abusive phishing registrations.",
            }
        )

    if features["num_subdomains"] >= 3:
        indicators.append(
            {
                "code": "EXCESSIVE_SUBDOMAINS",
                "severity": "moderate",
                "title": f"Excessive subdomain depth ({int(features['num_subdomains'])} subdomains)",
                "detail": "Deeply nested subdomains are often used to push the true domain name out of view on mobile screens.",
            }
        )

    matched_kws = [kw for kw in SUSPICIOUS_KEYWORDS if kw in lower_url]
    if matched_kws:
        preview = ", ".join(matched_kws[:5])
        indicators.append(
            {
                "code": "SUSPICIOUS_KEYWORDS",
                "severity": "moderate" if len(matched_kws) < 3 else "high",
                "title": f"Phishing-related keywords detected ({len(matched_kws)})",
                "detail": f"Detected keywords ({preview}) commonly used in credential harvesting and fake account alerts.",
            }
        )

    if features["url_length"] > 75:
        indicators.append(
            {
                "code": "LONG_URL",
                "severity": "low" if features["url_length"] <= 120 else "moderate",
                "title": f"Unusually long URL ({int(features['url_length'])} characters)",
                "detail": "Long URLs are often used to hide suspicious parameters or obscure the destination host.",
            }
        )

    if features["num_hyphens_host"] >= 2:
        indicators.append(
            {
                "code": "HYPHENATED_DOMAIN",
                "severity": "moderate",
                "title": f"Multiple hyphens in hostname ({int(features['num_hyphens_host'])})",
                "detail": "Attackers frequently combine brand names with hyphens (e.g., secure-bank-login.example) to imitate official domains.",
            }
        )

    if features["num_percent_encoded"] >= 2:
        indicators.append(
            {
                "code": "URL_ENCODING",
                "severity": "moderate",
                "title": f"Percent-encoded characters ({int(features['num_percent_encoded'])})",
                "detail": "Excessive URL encoding can be used to obfuscate malicious paths or bypass simple keyword filters.",
            }
        )

    if features["has_double_slash_redirect"] >= 1:
        indicators.append(
            {
                "code": "DOUBLE_SLASH_REDIRECT",
                "severity": "moderate",
                "title": "Embedded '//' redirect pattern in path",
                "detail": "Extra double slashes after the protocol can indicate an open-redirect chain.",
            }
        )

    if features["has_nonstandard_port"] >= 1:
        indicators.append(
            {
                "code": "NONSTANDARD_PORT",
                "severity": "moderate",
                "title": "Non-standard network port specified",
                "detail": "Consumer websites rarely require explicit non-standard ports in public links.",
            }
        )

    if features["hostname_entropy"] >= 3.8:
        indicators.append(
            {
                "code": "HIGH_DOMAIN_ENTROPY",
                "severity": "moderate",
                "title": "High hostname randomness (entropy)",
                "detail": "The domain contains seemingly random characters, which is characteristic of auto-generated phishing infrastructure.",
            }
        )

    if features["is_https"] < 1:
        indicators.append(
            {
                "code": "NO_HTTPS",
                "severity": "moderate",
                "title": "Connection does not use HTTPS",
                "detail": "Unencrypted HTTP links expose submitted data in transit. Never enter credentials on an HTTP page.",
            }
        )
    else:
        indicators.append(
            {
                "code": "HTTPS_ADVISORY",
                "severity": "info",
                "title": "HTTPS is present (not proof of legitimacy)",
                "detail": "HTTPS only encrypts traffic in transit. Many modern phishing sites also obtain free SSL/TLS certificates.",
            }
        )

    return {
        "hostname": hostname,
        "scheme": (parsed.scheme or "http").lower(),
        "indicators": indicators,
    }
