# Phishing URL Detection System

A machine-learning system that analyzes a URL and predicts whether it is a
**phishing attempt** or **legitimate**, with a confidence score and an
explanation of which red flags triggered the verdict.

Built in Python with scikit-learn. Demonstrates the full ML workflow:
feature engineering → training → evaluation → a usable tool.

```
  URL      : http://paypal.com.secure-login.xyz/verify@evil.tk
  Verdict  : PHISHING  (confidence 98%)
  Red flags:
     - contains '@' (hides real domain)
     - no HTTPS
     - suspicious keyword (login/verify/...)
     - suspicious top-level domain
```

## How it works

A model can't read a URL — it only understands numbers. So each URL is
converted into **12 numeric features** that capture known phishing signals:

| Feature | Why it matters |
|---|---|
| URL / hostname length | Phishing URLs are often long, to bury the real domain |
| number of dots / hyphens / subdomains | Used to mimic brands (`paypal.com.evil.ru`) |
| has `@` symbol | A trick that hides the true destination |
| uses a raw IP address | Legit sites rarely expose a bare IP |
| HTTPS present | Most legit sites use HTTPS |
| suspicious keywords | `login`, `verify`, `account`, `secure`, ... |
| suspicious TLD | Cheap, commonly-abused endings like `.xyz`, `.tk` |

Those features feed a **Random Forest classifier** — a model that builds many
decision trees and lets them vote. It learns the patterns from thousands of
labeled examples instead of relying on hand-written rules.

## Results

Trained on ~5,700 labeled URLs (balanced phishing/legit). On a held-out test
set and on a separate set of hand-crafted realistic URLs, the model correctly
classifies obvious and moderately tricky cases, and — importantly — reports
**lower confidence on genuinely ambiguous URLs** rather than guessing blindly.

Most influential features (from the trained model):
`num_hyphens`, `has_https`, `has_suspicious_word`, `has_suspicious_tld`.

## Setup

```bash
pip install -r requirements.txt
python make_dataset.py     # builds data/urls.csv
python train.py            # trains and saves model.pkl
```

## Usage

```bash
python cli.py                                   # interactive prompt
python cli.py "http://paypal-secure.xyz/login"  # check one URL
```

## Run the tests

```bash
python tests/test_detector.py
```

## Project structure

```
phishing-detector/
├── src/features.py          # URL -> numeric features (the core skill)
├── make_dataset.py          # builds the labeled training data
├── train.py                 # trains + evaluates + saves the model
├── cli.py                   # type a URL, get a verdict (uses model.pkl)
├── tests/test_detector.py
├── requirements.txt
└── data/urls.csv            # generated dataset
```

## Honest limitations

- **The dataset is synthetic**, generated from documented phishing patterns so
  the project is self-contained and reproducible. Real-world phishing is
  messier; on live data, expect lower accuracy than on this controlled set. A
  strong next step is retraining on a public dataset such as PhishTank or the
  UCI / Mendeley phishing-URL datasets.
- **URL-only analysis.** It does not fetch the page, inspect content, check
  domain age/WHOIS, or analyze email bodies — all natural future extensions.
- **Features encode known tricks.** Novel evasion techniques not represented in
  the features would be missed. Detection is an arms race.

## What I learned

The end-to-end ML workflow — turning raw data into numeric features (the part
that matters most), training and *honestly* evaluating a classifier, reading a
confusion matrix and feature importances, and understanding why a suspiciously
perfect score is a warning sign rather than a win. Connects directly to my data
analytics background and to defensive security.

---
*Built as part of an ethical-hacking course. Defensive security + ML.*
