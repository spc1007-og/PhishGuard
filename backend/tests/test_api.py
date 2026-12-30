import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient

from app.features import FEATURE_NAMES, extract_features
from app.main import app
from app.scoring import url_hash

client = TestClient(app)

SAFE = "https://www.wikipedia.org/wiki/Machine_learning"
BAD = "http://192.168.10.5@secure-login-verify-account.example.xyz/update/password?id=1"


def test_feature_names_complete():
    assert list(extract_features(SAFE).keys()) == FEATURE_NAMES


def test_ip_and_at_detected():
    f = extract_features(BAD)
    assert f["has_at"] == 1
    assert f["risky_tld"] == 1
    assert f["suspicious_words"] >= 3


def test_hash_is_stable_and_normalised():
    assert url_hash("Example.com/") == url_hash("http://example.com")


def test_health():
    assert client.get("/health").json() == {"status": "ok"}


def test_safe_url():
    r = client.post("/analyze/url", json={"url": SAFE})
    assert r.status_code == 200
    assert r.json()["verdict"] == "safe"


def test_bad_url_scores_higher():
    safe = client.post("/analyze/url", json={"url": SAFE}).json()
    bad = client.post("/analyze/url", json={"url": BAD}).json()
    assert bad["risk_score"] > safe["risk_score"]
    assert bad["verdict"] in ("suspicious", "phishing")
    assert bad["reasons"]


def test_rejects_empty():
    assert client.post("/analyze/url", json={"url": ""}).status_code == 422


def test_prefix_does_not_change_features():
    assert extract_features("https://www.example.com/a") == extract_features("example.com/a")


def test_hash_keeps_path_case():
    assert url_hash("https://bit.ly/AbC") != url_hash("https://bit.ly/abc")


def test_malformed_url_does_not_crash():
    assert client.post("/analyze/url", json={"url": "http://[bad.example/x"}).status_code == 200
