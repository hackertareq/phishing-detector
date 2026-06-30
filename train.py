"""
train.py — train the phishing-detection model.

Pipeline:
  1. Load the labeled URLs from data/urls.csv
  2. Turn every URL into numeric features (using src/features.py)
  3. Split into a training set and a test set
  4. Train a Random Forest classifier
  5. Measure accuracy on the test set (URLs the model never saw)
  6. Save the trained model to model.pkl for the CLI to use

Run:  python train.py
"""

import sys
import csv
import pickle

sys.path.insert(0, "src")
from features import extract_features   # noqa: E402

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, confusion_matrix, classification_report


def load_data(path="data/urls.csv"):
    """Read the CSV and return parallel lists: feature-dicts and labels."""
    feature_rows = []
    labels = []
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            feature_rows.append(extract_features(row["url"]))
            labels.append(int(row["label"]))
    return feature_rows, labels


def dicts_to_matrix(feature_dicts):
    """Convert a list of feature-dicts into a plain list-of-lists (the X matrix).
    We sort the keys so every row has its numbers in the same order."""
    keys = sorted(feature_dicts[0].keys())
    matrix = [[d[k] for k in keys] for d in feature_dicts]
    return matrix, keys


def main():
    print("Loading data and extracting features...")
    feature_dicts, y = load_data()
    X, feature_names = dicts_to_matrix(feature_dicts)

    # Split: 80% to learn from, 20% held back to test honestly.
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print(f"Training on {len(X_train)} URLs, testing on {len(X_test)}...")
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X_train, y_train)   # <-- this is "learning"

    # Evaluate on URLs the model has never seen.
    predictions = model.predict(X_test)
    acc = accuracy_score(y_test, predictions)

    print(f"\nAccuracy on unseen URLs: {acc:.1%}\n")
    print("Confusion matrix (rows = actual, cols = predicted):")
    print("            pred_legit  pred_phish")
    cm = confusion_matrix(y_test, predictions)
    print(f"  legit       {cm[0][0]:>6}      {cm[0][1]:>6}")
    print(f"  phishing    {cm[1][0]:>6}      {cm[1][1]:>6}")
    print()
    print(classification_report(y_test, predictions,
                                target_names=["legit", "phishing"]))

    # Which features mattered most? (great for the README / understanding)
    importances = sorted(zip(feature_names, model.feature_importances_),
                         key=lambda x: x[1], reverse=True)
    print("Most important features:")
    for name, score in importances[:6]:
        print(f"   {name:22} {score:.3f}")

    # Save the model AND the feature order so the CLI uses them identically.
    with open("model.pkl", "wb") as f:
        pickle.dump({"model": model, "feature_names": feature_names}, f)
    print("\nSaved trained model to model.pkl")


if __name__ == "__main__":
    main()
