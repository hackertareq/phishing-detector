"""
make_dataset.py — builds a labeled dataset of legitimate and phishing URLs.

We generate URLs from realistic patterns rather than scraping the web, so the
project is fully self-contained and reproducible. Patterns are based on
documented phishing characteristics (typosquatting, suspicious TLDs, IP hosts,
brand names in subdomains, etc.) and on how normal sites are structured.

Output: data/urls.csv  with two columns: url,label   (label 1 = phishing, 0 = legit)
"""

import csv
import random

random.seed(42)  # makes the output the same every run (reproducible)

# --- Legit building blocks ---
LEGIT_DOMAINS = [
    "google.com", "youtube.com", "facebook.com", "wikipedia.org", "amazon.com",
    "twitter.com", "instagram.com", "linkedin.com", "microsoft.com", "apple.com",
    "github.com", "stackoverflow.com", "reddit.com", "netflix.com", "spotify.com",
    "paypal.com", "ebay.com", "cnn.com", "bbc.com", "nytimes.com",
    "dropbox.com", "adobe.com", "wordpress.com", "medium.com", "quora.com",
    "bdjobs.com", "daraz.com.bd", "prothomalo.com", "bkash.com", "10minuteschool.com",
]
LEGIT_PATHS = [
    "", "/", "/about", "/contact", "/products", "/help", "/login", "/search?q=news",
    "/blog/2024/article", "/user/profile", "/settings", "/home", "/explore",
    "/watch?v=abc123", "/wiki/Main_Page", "/dashboard",
]

# --- Phishing building blocks ---
BRANDS = ["paypal", "apple", "amazon", "microsoft", "netflix", "bank",
          "facebook", "google", "bkash", "ebay", "instagram"]
PHISH_TLDS = [".xyz", ".tk", ".top", ".gq", ".ml", ".cf", ".buzz", ".online", ".click"]
PHISH_WORDS = ["secure", "login", "verify", "account", "update", "confirm",
               "signin", "webscr", "support", "billing"]
PHISH_PATHS = [
    "/login.php", "/verify?account=update", "/secure/confirm.html",
    "/update-info", "/signin?redirect=home", "/account/verify",
    "/webscr?cmd=login", "/billing/update.php",
]


def make_legit():
    domain = random.choice(LEGIT_DOMAINS)
    path = random.choice(LEGIT_PATHS)
    scheme = "https://" if random.random() < 0.9 else "http://"
    www = "www." if random.random() < 0.5 else ""
    return f"{scheme}{www}{domain}{path}"


def make_phish():
    style = random.randint(0, 4)
    brand = random.choice(BRANDS)
    word = random.choice(PHISH_WORDS)
    tld = random.choice(PHISH_TLDS)
    path = random.choice(PHISH_PATHS)

    if style == 0:  # brand + word in a cheap-TLD domain, no https
        return f"http://{brand}-{word}{tld}{path}"
    if style == 1:  # brand as a subdomain of an unrelated domain
        return f"http://{brand}.{word}-{random.randint(10,999)}{tld}{path}"
    if style == 2:  # raw IP address host
        ip = ".".join(str(random.randint(1, 254)) for _ in range(4))
        return f"http://{ip}/{brand}{path}"
    if style == 3:  # @ trick to hide real destination
        return f"http://{brand}.com@{word}-portal{tld}{path}"
    # style 4: long hyphenated chain of words
    chain = "-".join(random.sample(PHISH_WORDS + BRANDS, 4))
    return f"http://{chain}{tld}{path}"


def make_tricky_legit():
    """Legit URLs that happen to look a bit suspicious (long, has 'login', etc.)."""
    domain = random.choice(LEGIT_DOMAINS)
    word = random.choice(["login", "secure", "account", "verify", "signin"])
    long_path = "/" + "/".join(random.sample(
        ["app", "user", word, "session", "oauth", "callback", "redirect"], 4))
    return f"https://{word}.{domain}{long_path}?token={random.randint(1000,9999)}"


def make_tricky_phish():
    """Phishing that tries hard to look legit (https, normal-ish TLD, short)."""
    brand = random.choice(BRANDS)
    typo = brand.replace("a", "4") if "a" in brand else brand + "1"
    tld = random.choice([".com", ".net", ".org", ".co"])  # not obviously cheap
    scheme = "https://" if random.random() < 0.5 else "http://"
    return f"{scheme}{typo}-{random.choice(['support','help','team'])}{tld}/login"


def build(n_each=2500):
    rows = []
    for _ in range(n_each):
        rows.append((make_legit(), 0))
        rows.append((make_phish(), 1))
    # Add ~15% hard cases on each side so the problem isn't trivially separable.
    for _ in range(int(n_each * 0.15)):
        rows.append((make_tricky_legit(), 0))
        rows.append((make_tricky_phish(), 1))
    random.shuffle(rows)
    return rows


if __name__ == "__main__":
    rows = build()
    with open("data/urls.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "label"])
        writer.writerows(rows)
    legit = sum(1 for _, l in rows if l == 0)
    phish = sum(1 for _, l in rows if l == 1)
    print(f"Wrote {len(rows)} URLs to data/urls.csv  ({legit} legit, {phish} phishing)")
