"""Train the SMS model.  python ml/train_message_model.py --data data/sms.tsv

Expects the UCI SMS Spam Collection: one message per line, "ham<TAB>text" or
"spam<TAB>text". Note: its label is SPAM, which is wider than phishing.
"""
import argparse
import csv
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

p = argparse.ArgumentParser()
p.add_argument("--data", required=True)
p.add_argument("--out", default=str(Path(__file__).parent / "message_model.joblib"))
a = p.parse_args()

df = pd.read_csv(a.data, sep="\t", names=["label", "text"], quoting=csv.QUOTE_NONE).drop_duplicates("text")
y = (df["label"] == "spam").astype(int)
X_train, X_test, y_train, y_test = train_test_split(df["text"], y, test_size=0.2, stratify=y, random_state=42)
model = Pipeline([
    ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True)),
    ("clf", LogisticRegression(class_weight="balanced", C=10, max_iter=1000)),
])
model.fit(X_train, y_train)
pred = model.predict(X_test)
print(len(df), "unique messages,", int(y.sum()), "spam")
print(classification_report(y_test, pred, target_names=["normal", "spam"], digits=3))
print("Confusion matrix (rows = actual, columns = predicted):")
print(confusion_matrix(y_test, pred))
joblib.dump(model, a.out)
print("Saved", a.out)
