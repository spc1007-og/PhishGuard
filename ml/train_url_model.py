"""Train the URL classifier.  python ml/train_url_model.py --data data/urls.csv

Expects columns url,label (1 = phishing) from prepare_data.py. All links from one
website stay on the same side of the split, so the test uses unseen websites.
"""
import argparse
import sys
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import GroupShuffleSplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from app.features import FEATURE_NAMES, feature_vector, strip_prefix  # noqa: E402

p = argparse.ArgumentParser()
p.add_argument("--data", required=True)
p.add_argument("--out", default=str(ROOT / "ml" / "url_model.joblib"))
a = p.parse_args()

df = pd.read_csv(a.data).dropna(subset=["url", "label"]).reset_index(drop=True)
y = df["label"].astype(int)
X = [feature_vector(u) for u in df["url"]]
sites = df["url"].map(lambda u: strip_prefix(u).split("/")[0].lower())
train, test = next(GroupShuffleSplit(1, test_size=0.2, random_state=42).split(X, y, sites))

model = RandomForestClassifier(200, min_samples_leaf=2, class_weight="balanced", n_jobs=-1, random_state=42)
model.fit([X[i] for i in train], y[train])
pred = pd.Series(model.predict([X[i] for i in test]), index=test)
names = ["legitimate", "phishing"]
print(classification_report(y[test], pred, target_names=names))
print("Confusion matrix (rows = actual, columns = predicted):")
print(confusion_matrix(y[test], pred))
if "source" in df:
    for src, part in df.loc[test].groupby("source"):
        print(f"\nOnly {src}:")
        print(classification_report(y[part.index], pred[part.index], target_names=names, zero_division=0))
print("Most useful features:")
for name, w in sorted(zip(FEATURE_NAMES, model.feature_importances_), key=lambda t: -t[1])[:8]:
    print(f"  {name:18s} {w:.3f}")
joblib.dump(model, a.out)
print("Saved", a.out)
