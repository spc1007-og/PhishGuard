"""Turns a URL or message into a verdict. Uses trained models if present."""

import hashlib
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import joblib

from .features import explain, extract_features, feature_vector, normalize_url

ML_DIR = Path(__file__).resolve().parents[2] / "ml"


@lru_cache
def _load(name: str):
    path = ML_DIR / name
    return joblib.load(path) if path.exists() else None


def url_hash(url: str) -> str:
    """Stable fingerprint of a URL. This is what would be stored on-chain."""
    try:
        parts = urlsplit(normalize_url(url))
    except ValueError:  # malformed link: hash the text as typed
        return "0x" + hashlib.sha256(url.strip().encode()).hexdigest()
    # Domains ignore upper/lower case but paths do not, so lower only the domain.
    canonical = f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path.rstrip('/')}"
    if parts.query:
        canonical += "?" + parts.query
    return "0x" + hashlib.sha256(canonical.encode()).hexdigest()


def rule_based_score(url: str) -> float:
    """Rough 0-1 risk score used when no trained model is available."""
    f = extract_features(url)
    score = 0.0
    score += 0.35 * f["has_ip"]
    score += 0.2 * f["has_at"]
    score += 0.15 * f["is_shortener"]
    score += 0.15 * f["has_punycode"]
    score += 0.15 * f["risky_tld"]
    score += 0.1 * min(f["suspicious_words"], 3)
    score += 0.1 * (f["num_subdomains"] >= 3)
    score += 0.1 * (f["url_length"] > 75)
    score += 0.05 * url.strip().lower().startswith("http://")
    return round(min(score, 1.0), 3)


def verdict_for(score: float) -> str:
    if score >= 0.7:
        return "phishing"
    if score >= 0.4:
        return "suspicious"
    return "safe"


def analyze_url(url: str) -> dict:
    model = _load("url_model.joblib")
    if model is not None:
        score = float(model.predict_proba([feature_vector(url)])[0][1])
        source = "model"
    else:
        score = rule_based_score(url)
        source = "rules"
    score = round(score, 3)
    return {
        "url": url,
        "url_hash": url_hash(url),
        "verdict": verdict_for(score),
        "risk_score": score,
        "reasons": explain(url),
        "scored_by": source,
    }


def analyze_message(text: str) -> dict:
    """Score an SMS or email. The text is never stored or put on-chain."""
    model = _load("message_model.joblib")
    if model is None:
        raise RuntimeError("Train the message model first: python ml/train_message_model.py")
    score = round(float(model.predict_proba([text])[0][1]), 3)
    # Words present in this message that push the score up, strongest first.
    vec = model.named_steps["tfidf"]
    weights = vec.transform([text]).multiply(model.named_steps["clf"].coef_[0]).tocoo()
    names = vec.get_feature_names_out()
    top = sorted(zip(weights.data, weights.col), reverse=True)[:5]
    return {
        "verdict": verdict_for(score),
        "risk_score": score,
        "suspicious_terms": [names[c] for w, c in top if w > 0],
    }
