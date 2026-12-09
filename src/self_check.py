"""Verify included files and real model inference without launching Streamlit."""
import json
from pathlib import Path
import joblib
import pandas as pd
from src.inference import analyze_url, assess_risk, format_model_score
from src.url_features import FEATURE_NAMES, FEATURE_VERSION, extract_features, normalize_url

root = Path(__file__).resolve().parents[1]
model_file = root / "models" / "phishguard_model.joblib"
data_file = root / "data" / "PhiUSIIL_Phishing_URL_Dataset.csv"
comparison_file = root / "results" / "model_comparison.csv"
report_file = root / "results" / "training_report.json"
for p in [model_file, data_file, comparison_file, report_file]:
    assert p.exists() and p.stat().st_size > 50, f"Missing file: {p}"
bundle = joblib.load(model_file)  # Trusted bundled model only
assert bundle["feature_version"] == FEATURE_VERSION
assert bundle["feature_names"] == FEATURE_NAMES
assert {0, 1} == set(bundle["model"].classes_)
assert extract_features("example.com") == extract_features("https://www.example.com")
model = bundle["model"]
for domain in ("www.facebook.com", "www.google.com"):
    origin = "https://" + domain
    assert extract_features(origin) == extract_features(origin + "/")
    assert analyze_url(model, origin)["prediction"] == analyze_url(model, origin + "/")["prediction"]
    assert analyze_url(model, origin + "/")["prediction"] == 1
assert extract_features("https://example.com/account") != extract_features("https://example.com/account/")
assert format_model_score(0.9999955999882321) == ">99.9%"
assert format_model_score(0.0000044000117679) == "<0.1%"
reference = (
    "https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.HistGradientBoostingClassifier.html"
    "#sklearn.ensemble.HistGradientBoostingClassifier"
)
documentation = analyze_url(model, reference)
assert documentation["recognized_service_route"]
assert assess_risk(documentation).safety_label in {"Safe", "Use caution"}
report = json.loads(report_file.read_text(encoding="utf-8"))
comparison = pd.read_csv(comparison_file)
assert len(comparison) >= 3
assert bundle["model_name"] in set(comparison["Model"])
assert report["dataset_audit"]["original_rows"] == 235795
assert report["dataset_audit"]["usable_distinct_urls"] > 5000
print("\nPHISHGUARD PROFESSIONAL PROJECT CHECK - ALL FILE CHECKS PASSED")
print("Active ML model:", bundle["model_name"])
print("Real original dataset records:", report["dataset_audit"]["original_rows"])
print("Unique usable URLs:", report["dataset_audit"]["usable_distinct_urls"])
for url in ["example.com", "https://www.google.com", "https://bit.ly/demo123", "http://verify-login.test/account"]:
    x = pd.DataFrame([extract_features(url)], columns=FEATURE_NAMES)
    pred = int(bundle["model"].predict(x)[0])
    score = float(bundle["model"].predict_proba(x)[0][list(bundle["model"].classes_).index(0)])
    print(f" {url} -> label {pred}, raw ML phishing score {format_model_score(score)}")
print("Note: this model's scores are not calibrated safety probabilities.")
