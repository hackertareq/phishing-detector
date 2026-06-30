"""
test_detector.py — tests for the phishing detector.

Covers feature extraction (no model needed) and, if a trained model
exists, end-to-end classification on obvious cases.

Run with:  python tests/test_detector.py
"""

import sys
import os
import pickle

sys.path.insert(0, "src")
from features import extract_features, is_ip_address


def test_https_detected():
    assert extract_features("https://google.com")["has_https"] == 1
    assert extract_features("http://google.com")["has_https"] == 0


def test_at_symbol_detected():
    assert extract_features("http://a.com@evil.tk")["has_at_symbol"] == 1
    assert extract_features("http://a.com/path")["has_at_symbol"] == 0


def test_ip_address_detected():
    assert is_ip_address("192.168.1.1") is True
    assert is_ip_address("google.com") is False
    assert extract_features("http://10.0.0.1/login")["has_ip_address"] == 1


def test_suspicious_word_detected():
    assert extract_features("http://x.com/verify-account")["has_suspicious_word"] == 1
    assert extract_features("http://x.com/photos")["has_suspicious_word"] == 0


def test_suspicious_tld_detected():
    assert extract_features("http://site.xyz/")["has_suspicious_tld"] == 1
    assert extract_features("http://site.com/")["has_suspicious_tld"] == 0


def test_counts():
    f = extract_features("http://a-b-c.com/x/y")
    assert f["num_hyphens"] == 2
    assert f["num_dots"] == 1


def test_model_classifies_obvious_cases():
    """Only runs if a model has been trained."""
    if not os.path.exists("model.pkl"):
        print("  (skipped end-to-end test: no model.pkl — run train.py)")
        return
    with open("model.pkl", "rb") as f:
        bundle = pickle.load(f)
    model, names = bundle["model"], bundle["feature_names"]

    def predict(url):
        feats = extract_features(url)
        return model.predict([[feats[k] for k in names]])[0]

    assert predict("https://www.google.com") == 0          # legit
    assert predict("http://paypal-verify.xyz/login@x.tk") == 1  # phishing


def run_all():
    tests = [v for k, v in globals().items() if k.startswith("test_")]
    passed = 0
    for t in tests:
        try:
            t()
            print(f"  PASS  {t.__name__}")
            passed += 1
        except AssertionError as e:
            print(f"  FAIL  {t.__name__}: {e}")
    print(f"\n{passed}/{len(tests)} tests passed.")


if __name__ == "__main__":
    run_all()
