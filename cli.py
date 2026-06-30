#!/usr/bin/env python3
"""
cli.py — type a URL, get a phishing/legit verdict with confidence.

Usage:
    python cli.py                                  # interactive prompt
    python cli.py "http://paypal-secure.xyz/login" # check one URL directly

Requires a trained model. If model.pkl is missing, run:  python train.py
"""

import sys
import os
import pickle

sys.path.insert(0, "src")
from features import extract_features   # noqa: E402

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
BOLD = "\033[1m"
RESET = "\033[0m"


def load_model(path="model.pkl"):
    if not os.path.exists(path):
        print(f"{RED}No trained model found ({path}).{RESET}")
        print("Run this first:  python train.py")
        sys.exit(1)
    with open(path, "rb") as f:
        bundle = pickle.load(f)
    return bundle["model"], bundle["feature_names"]


def classify(url, model, feature_names):
    """Return (verdict_str, confidence_float, feature_dict) for one URL."""
    feats = extract_features(url)
    X = [[feats[k] for k in feature_names]]
    pred = model.predict(X)[0]                 # 0 = legit, 1 = phishing
    confidence = model.predict_proba(X)[0][pred]
    verdict = "PHISHING" if pred == 1 else "LEGITIMATE"
    return verdict, confidence, feats


def show(url, model, feature_names):
    verdict, conf, feats = classify(url, model, feature_names)
    color = RED if verdict == "PHISHING" else GREEN

    print(f"\n  URL      : {url}")
    print(f"  Verdict  : {color}{BOLD}{verdict}{RESET}  (confidence {conf:.0%})")

    # Show which red flags fired — makes the verdict explainable.
    flags = []
    if feats["has_at_symbol"]:        flags.append("contains '@' (hides real domain)")
    if feats["has_ip_address"]:       flags.append("uses a raw IP address")
    if not feats["has_https"]:        flags.append("no HTTPS")
    if feats["has_suspicious_word"]:  flags.append("suspicious keyword (login/verify/...)")
    if feats["has_suspicious_tld"]:   flags.append("suspicious top-level domain")
    if feats["num_hyphens"] >= 3:     flags.append(f"many hyphens ({feats['num_hyphens']})")
    if feats["url_length"] > 50:      flags.append(f"long URL ({feats['url_length']} chars)")

    if flags:
        print(f"  {YELLOW}Red flags:{RESET}")
        for fl in flags:
            print(f"     - {fl}")
    print()


def main():
    model, feature_names = load_model()

    if len(sys.argv) > 1:
        show(sys.argv[1], model, feature_names)
        return

    print(f"{BOLD}Phishing URL Detector{RESET}  (type 'quit' to exit)")
    while True:
        try:
            url = input("\nEnter a URL to check: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if url.lower() in ("quit", "exit", "q", ""):
            break
        show(url, model, feature_names)


if __name__ == "__main__":
    main()
