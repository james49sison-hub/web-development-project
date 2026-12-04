"""Audit original UCI dataset rows, labels, and duplicates (portable paths)."""
from pathlib import Path
import pandas as pd

root = Path(__file__).resolve().parents[1]
files = list((root / "data").rglob("PhiUSIIL_Phishing_URL_Dataset.csv"))
if len(files) != 1:
    raise SystemExit("Expected one PhiUSIIL_Phishing_URL_Dataset.csv inside data/.")

path = files[0]
df = pd.read_csv(path, usecols=["URL", "label"])
conflicting = (df.dropna(subset=["URL", "label"]).groupby("URL")["label"].nunique() > 1).sum()
print("===== PHISHGUARD DATASET AUDIT =====")
print("Source: UCI PhiUSIIL Phishing URL Dataset, ID 967")
print("File:", path)
print("Total original rows:", len(df))
print("Distinct original URLs:", df["URL"].nunique(dropna=True))
print("Duplicate URL rows:", df.duplicated(subset=["URL"]).sum())
print("Missing values:\n", df.isna().sum().to_string())
print("Label distribution (0=phishing, 1=legitimate):\n", df["label"].value_counts(dropna=False).to_string())
print("Same URL assigned conflicting labels:", int(conflicting))
print("Dataset requirement (> 5000 distinct original URLs):", "PASS" if df["URL"].nunique(dropna=True) > 5000 else "FAIL")
