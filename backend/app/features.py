"""URL feature extraction for PhishGuard.

Only the URL text is analysed. The URL is never opened or fetched.
"""

import math
import re
from collections import Counter
from urllib.parse import urlparse

import tldextract

# Use the suffix list bundled with the package so it never needs network access.
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

SUSPICIOUS_WORDS = (
    "login", "signin", "verify", "update", "secure", "account", "bank",
    "confirm", "password", "wallet", "free", "bonus", "gift", "urgent",
    "suspend", "invoice", "payment","kyc",
)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly"}
RISKY_TLDS = {"zip", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "support"}
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

FEATURE_NAMES = [
    "url_length", "hostname_length", "path_length", "num_dots", "num_hyphens",
    "num_digits", "num_special", "num_subdomains", "has_ip", "has_at",
    "has_port", "is_shortener", "risky_tld", "suspicious_words",
    "digit_ratio", "host_entropy", "has_punycode", "path_depth", "num_params",
]


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def normalize_url(url: str) -> str:
    """Trim whitespace and add a scheme if missing so urlparse finds the host."""
    url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def strip_prefix(url: str) -> str:
    """Drop http(s):// and www. before measuring.

    Datasets differ in whether links carry these, so a model would learn which
    dataset a link came from instead of learning what phishing looks like.
    """
    url = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", url.strip())
    return re.sub(r"^www\.", "", url, flags=re.I)


def extract_features(url: str) -> dict:
    """Return a dict of numeric features, in the order of FEATURE_NAMES."""
    url = strip_prefix(url)
    try:
        parsed = urlparse("http://" + url)
        parsed.hostname
    except ValueError:  # malformed link, e.g. a stray '['
        parsed = urlparse("http://" + re.sub(r"[\[\]]", "", url))
    host = (parsed.hostname or "").lower()
    parts = _extract(host)
    registered = (
        f"{parts.domain}.{parts.suffix}" if parts.domain and parts.suffix else host
    )
    subdomain_labels = [p for p in parts.subdomain.split(".") if p]
    lowered = url.lower()

    feats = {
        "url_length": len(url),
        "hostname_length": len(host),
        "path_length": len(parsed.path),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_digits": sum(ch.isdigit() for ch in url),
        "num_special": sum(not ch.isalnum() for ch in url),
        "num_subdomains": len(subdomain_labels),
        "has_ip": int(bool(IP_RE.match(host))),
        "has_at": int("@" in url),
        "has_port": int(parsed.port is not None) if _safe_port(parsed) else 0,
        "is_shortener": int(registered in SHORTENERS),
        "risky_tld": int(parts.suffix.split(".")[-1] in RISKY_TLDS),
        "suspicious_words": sum(w in lowered for w in SUSPICIOUS_WORDS),
        "digit_ratio": sum(ch.isdigit() for ch in url) / max(len(url), 1),
        "host_entropy": round(_entropy(host), 4),
        "has_punycode": int("xn--" in host),
        "path_depth": len([p for p in parsed.path.split("/") if p]),
        "num_params": len([p for p in parsed.query.split("&") if p]),
    }
    return {name: feats[name] for name in FEATURE_NAMES}


def _safe_port(parsed) -> bool:
    try:
        parsed.port
        return True
    except ValueError:
        return False


def feature_vector(url: str) -> list:
    feats = extract_features(url)
    return [feats[name] for name in FEATURE_NAMES]


def explain(url: str) -> list:
    """Plain-language reasons based on simple rules. Used until SHAP is added."""
    f = extract_features(url)
    reasons = []
    if f["has_ip"]:
        reasons.append("Uses a raw IP address instead of a domain name.")
    if f["has_at"]:
        reasons.append("Contains an '@' symbol, which can hide the real destination.")
    if f["is_shortener"]:
        reasons.append("Uses a link shortener, so the real destination is hidden.")
    if f["has_punycode"]:
        reasons.append("Uses punycode, which can imitate trusted domains with lookalike characters.")
    if f["risky_tld"]:
        reasons.append("Ends in a domain extension often abused for scams.")
    if f["num_subdomains"] >= 3:
        reasons.append("Has many subdomains, a common trick to look like a trusted brand.")
    if f["suspicious_words"] >= 2:
        reasons.append("Contains several urgent or account-related words (e.g. login, verify, secure).")
    if f["url_length"] > 75:
        reasons.append("Unusually long URL.")
    if f["num_hyphens"] >= 3:
        reasons.append("Contains many hyphens, often seen in fake domains.")
    if url.strip().lower().startswith("http://"):
        reasons.append("Does not use HTTPS.")
    if f["has_port"]:
        reasons.append("Uses a non-standard port.")
    return reasons
