# features.py
# Step 1: turn a URL (text) into a list of numbers (features)
# that a machine learning model can learn from.

import re
from urllib.parse import urlparse   # a built-in tool that splits URLs into parts

# Words that show up far more often in phishing URLs than safe ones.
SUSPICIOUS_WORDS = [
    "login", "verify", "account", "secure", "update", "bank",
    "confirm", "password", "signin", "ebayisapi", "webscr", "paypal",
]

# Cheap or commonly-abused top-level domains.
SUSPICIOUS_TLDS = [".xyz", ".tk", ".top", ".gq", ".ml", ".cf", ".buzz"]


def extract_features(url):
    """Turn one URL into a dictionary of numeric features."""
    url = url.strip()
    lower = url.lower()

    # urlparse splits "http://site.com/path" into pieces we can inspect.
    parsed = urlparse(url if "://" in url else "http://" + url)
    hostname = parsed.hostname or ""

    features = {
        # --- length-based ---
        "url_length": len(url),
        "hostname_length": len(hostname),

        # --- character counts (count() counts how many times something appears) ---
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_slashes": url.count("/"),
        "num_digits": sum(c.isdigit() for c in url),  # how many characters are 0-9

        # --- yes/no flags (1 = yes, 0 = no) ---
        "has_at_symbol": 1 if "@" in url else 0,
        "has_https": 1 if lower.startswith("https://") else 0,
        "has_ip_address": 1 if is_ip_address(hostname) else 0,
        "has_suspicious_word": 1 if any(w in lower for w in SUSPICIOUS_WORDS) else 0,
        "has_suspicious_tld": 1 if any(lower.endswith(t) or t + "/" in lower
                                       for t in SUSPICIOUS_TLDS) else 0,

        # --- subdomain count: "a.b.paypal.com" has more dots = more suspicious ---
        "num_subdomains": max(0, hostname.count(".") - 1),
    }
    return features


def is_ip_address(hostname):
    """Return True if the hostname is a raw IP like 192.168.1.1"""
    # Four groups of 1-3 digits separated by dots.
    return re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname) is not None


if __name__ == "__main__":
    # Try it on one safe and one obviously-phishing URL.
    examples = [
        "https://www.google.com",
        "http://paypal-secure-login.verify-account.xyz/update?id=1@evil.tk",
    ]
    for u in examples:
        print(f"\nURL: {u}")
        for name, value in extract_features(u).items():
            print(f"   {name:20} = {value}")
