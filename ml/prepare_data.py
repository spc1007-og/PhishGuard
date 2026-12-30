"""Combine URL datasets into data/urls.csv with one meaning: label 1 = phishing.

    python ml/prepare_data.py --phiusiil data/phiusiil.csv --kaggle data/kaggle.csv

PhiUSIIL uses the OPPOSITE labels (1 = legitimate), so they are flipped here.
The Kaggle "Malicious URLs" file has columns url,type; we keep benign + phishing.
"""
import argparse

import pandas as pd

p = argparse.ArgumentParser()
p.add_argument("--phiusiil")
p.add_argument("--kaggle")
p.add_argument("--per-class", type=int, default=40000, help="max rows per class per source")
p.add_argument("--out", default="data/urls.csv")
a = p.parse_args()

frames = []
if a.phiusiil:
    d = pd.read_csv(a.phiusiil, usecols=["URL", "label"], encoding="utf-8-sig")
    frames.append(pd.DataFrame({"url": d["URL"], "label": 1 - d["label"], "source": "phiusiil"}))
if a.kaggle:
    d = pd.read_csv(a.kaggle, usecols=["url", "type"])
    d = d[d["type"].isin(["benign", "phishing"])]
    frames.append(pd.DataFrame({"url": d["url"], "label": (d["type"] == "phishing").astype(int), "source": "kaggle"}))
if not frames:
    p.error("give --phiusiil and/or --kaggle")

df = pd.concat(frames).dropna().drop_duplicates("url")
df = df.sample(frac=1, random_state=42).groupby(["source", "label"]).head(a.per_class)
df.to_csv(a.out, index=False)
print(df.groupby(["source", "label"]).size())
print("Phishing examples (check these look like scams):")
print(df[df.label == 1].url.head(5).to_string(index=False))
