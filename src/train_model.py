"""Train on PhiUSIIL and the optional legitimate URL supplement.

Compare full-address and hostname features on hostname-disjoint partitions.
Training, validation and test sets group www and apex hostname variants.
"""
from __future__ import annotations

import json
import argparse
import random
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, quote_plus, urlencode, urlsplit

import joblib
import pandas as pd
from sklearn.compose import make_column_transformer
from sklearn.base import clone
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, classification_report, confusion_matrix,
    f1_score, precision_score, recall_score,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from src.url_features import (
    BASE_FEATURE_NAMES, FEATURE_NAMES, FEATURE_VERSION, LEGACY_FEATURE_NAMES, LEGACY_FEATURE_VERSION,
    extract_features, normalize_url,
)

BASE_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = BASE_DIR / "data"
MODEL_DIR = BASE_DIR / "models"
RESULTS_DIR = BASE_DIR / "results"
SOURCE = "UCI PhiUSIIL Phishing URL Dataset (ID 967)"
LEGITIMATE_URLS_PATH = DATA_DIR / "LEGITIMATE_URLS.csv"
LEGITIMATE_QUERY_URLS_PATH = DATA_DIR / "LEGITIMATE_QUERY_URLS.csv"
LEGITIMATE_HELP_URLS_PATH = DATA_DIR / "LEGITIMATE_HELP_URLS.csv"
REAL_NAVIGATION_URLS_PATH = DATA_DIR / "LEGITIMATE_REGIONAL_AND_NAVIGATION_URLS.csv"
LONG_URL_LENGTH = 100
LONG_URL_WEIGHT = 3.0
MIN_ORIGINAL_RECORDS = 5001  # Instructions say MORE THAN 5,000.
ACCOUNT_PATH = re.compile(r"(?:^|[/_.-])(?:log-?in|sign-?in|accounts?|auth|mail|inbox)(?=$|[/_.-])", re.IGNORECASE)
ACCOUNT_WEIGHT = 3.0
HOSTNAME_FEATURES = [
    "hostname_length", "ip_address", "subdomain_count", "has_punycode",
    "hostname_digit_ratio", "hostname_entropy", "hostname_hyphens", "hostname_max_label_length",
    "hostname_vowel_ratio", "hostname_digit_runs", "suffix_length", "suffix_com", "suffix_org",
    "suffix_net", "suffix_other",
]


def find_csv() -> Path:
    files = list(DATA_DIR.rglob("PhiUSIIL_Phishing_URL_Dataset.csv")) if DATA_DIR.exists() else []
    if len(files) != 1:
        raise FileNotFoundError(
            "Place exactly one original PhiUSIIL_Phishing_URL_Dataset.csv "
            "inside the data/ folder (or a subfolder)."
        )
    return files[0]


def load_dataset(csv_path: Path):
    raw = pd.read_csv(csv_path, usecols=["URL", "label"])
    original_rows = len(raw)
    unique_raw = int(raw["URL"].nunique(dropna=True))
    # Honest dataset-quality audit: all class-1 examples in the supplied
    # PhiUSIIL CSV have the same https://www. URL prefix, a domain-format bias.
    all_legitimate = raw[pd.to_numeric(raw["label"], errors="coerce") == 1]["URL"].dropna().astype(str)
    www_count = int(all_legitimate.str.lower().str.startswith("https://www.").sum())
    if original_rows < MIN_ORIGINAL_RECORDS or unique_raw < MIN_ORIGINAL_RECORDS:
        raise ValueError("The original dataset needs MORE THAN 5,000 distinct real URLs.")

    clean = raw.dropna(subset=["URL", "label"]).copy()
    clean["label"] = pd.to_numeric(clean["label"], errors="coerce")
    clean = clean[clean["label"].isin([0, 1])].copy()
    clean["label"] = clean["label"].astype(int)

    records = []
    invalid = 0
    for url, label in clean[["URL", "label"]].itertuples(index=False, name=None):
        try:
            normalized = normalize_url(str(url))
            features = extract_features(normalized)
            hostname = (urlsplit(normalized).hostname or "").lower().removeprefix("www.")
            records.append((normalized, label, hostname, features))
        except (ValueError, TypeError):
            invalid += 1

    if not records:
        raise ValueError("No URLs passed validation.")

    usable = pd.DataFrame(records, columns=["URL", "label", "hostname", "features"])
    conflicts = usable.groupby("URL")["label"].nunique()
    conflict_urls = set(conflicts[conflicts > 1].index)
    conflicting = len(conflict_urls)
    usable = usable[~usable["URL"].isin(conflict_urls)]
    usable = usable.drop_duplicates(subset="URL", keep="first")
    usable = usable.reset_index(drop=True)

    if len(usable) < MIN_ORIGINAL_RECORDS:
        raise ValueError(
            f"Only {len(usable)} distinct valid URLs remain; more than 5,000 are required."
        )
    if usable["label"].nunique() != 2:
        raise ValueError("Dataset must contain both label 0 (phishing) and 1 (legitimate).")

    X = pd.DataFrame.from_records(usable["features"], columns=FEATURE_NAMES)
    y = usable["label"].reset_index(drop=True)
    groups = usable["hostname"].reset_index(drop=True)
    legitimate_paths = usable.loc[y.eq(1), "URL"].map(lambda url: urlsplit(url).path)
    audit = {
        "source": SOURCE,
        "csv_filename": csv_path.name,
        "original_rows": original_rows,
        "original_distinct_urls": unique_raw,
        "invalid_urls_dropped": invalid,
        "conflicting_label_urls_dropped": conflicting,
        "usable_distinct_urls": len(usable),
        "class_distribution": {str(k): int(v) for k, v in y.value_counts().sort_index().items()},
        "feature_version": FEATURE_VERSION,
        "feature_names": FEATURE_NAMES,
        "label_mapping": {"0": "Potentially phishing", "1": "Likely legitimate"},
        "training_data_bias": {
            "legitimate_original_records": int(len(all_legitimate)),
            "legitimate_https_www_records": www_count,
            "legitimate_non_root_paths": int((~legitimate_paths.isin(["", "/"])).sum()),
            "warning": "Original dataset legitimate records overwhelmingly or entirely use the https://www. prefix. "
                       "Model feature extraction ignores leading www to reduce this artifact; "
                       "held-out accuracy still may not generalize to real websites.",
        },
    }
    account_paths = usable["URL"].map(lambda url: bool(ACCOUNT_PATH.search(urlsplit(url).path)))
    return X, y, groups, account_paths, usable["URL"], audit


def load_legitimate_examples(original_urls: set[str]) -> pd.DataFrame:
    """Read sampled public sitemap URLs and derive controlled query variants."""
    columns = ["URL", "hostname", "features", "source"]
    if not LEGITIMATE_URLS_PATH.exists():
        return pd.DataFrame(columns=columns)

    examples = pd.read_csv(LEGITIMATE_URLS_PATH, usecols=["URL", "source_sitemap"])
    seen = set()
    records = []
    rng = random.Random(44)
    for url, sitemap in examples.dropna().itertuples(index=False, name=None):
        try:
            normalized = normalize_url(url)
            parts = urlsplit(normalized)
            hostname = (parts.hostname or "").removeprefix("www.")
            sitemap_host = (urlsplit(sitemap).hostname or "").removeprefix("www.")
            if (parts.scheme != "https" or not hostname or hostname != sitemap_host
                    or parts.path in ("", "/") or parts.username or parts.fragment):
                continue
            if normalized not in original_urls and normalized not in seen:
                records.append((normalized, hostname, extract_features(normalized), "sitemap"))
                seen.add(normalized)
            if parts.query:
                continue
            # Build examples of ordinary navigation parameters. Keep them identified as synthetic.
            parameters = [
                ("utm_source", rng.choice(["newsletter", "community", "reference-guide"])),
                ("utm_medium", rng.choice(["email", "navigation", "social"])),
                ("utm_campaign", rng.choice(["spring-updates", "monthly-learning-resources", "public-documentation"])),
                ("locale", rng.choice(["en", "en-us", "en-gb"])),
                ("layout", rng.choice(["list", "expanded", "reader"])),
                ("page", str(rng.randrange(1, 30))),
                ("format", rng.choice(["html", "text", "standard"])),
                ("section", rng.choice(["guides", "reference", "overview"])),
            ]
            variant = parts._replace(query=urlencode(rng.sample(parameters, rng.randrange(2, 9)))).geturl()
            if variant not in original_urls and variant not in seen:
                records.append((variant, hostname, extract_features(variant), "synthetic_query"))
                seen.add(variant)
        except (TypeError, ValueError):
            continue
    return pd.DataFrame(records, columns=columns)


def supplement_partitions(examples, original_hosts):
    """Preserve PhiUSIIL's split and keep each supplemental host in one partition."""
    host_partition = {host: partition for partition, hosts in enumerate(original_hosts) for host in hosts}
    new_hosts = sorted(set(examples["hostname"]) - host_partition.keys())
    random.Random(45).shuffle(new_hosts)
    for index, host in enumerate(new_hosts):
        host_partition[host] = (1, 2, 0, 0, 0)[index % 5]
    return examples["hostname"].map(host_partition)


def public_examples(csv_path: Path, seen_urls: set[str], source: str) -> pd.DataFrame:
    columns = ["URL", "hostname", "features", "source"]
    records = []
    if csv_path.exists():
        pages = pd.read_csv(csv_path, usecols=["URL", "source_page"])
        for url, source_page in pages[["URL", "source_page"]].dropna().itertuples(index=False, name=None):
            try:
                normalized = normalize_url(url)
                parts = urlsplit(normalized)
                hostname = (parts.hostname or "").removeprefix("www.")
                source_parts = urlsplit(source_page)
                if (parts.scheme == source_parts.scheme == "https" and hostname
                        and hostname == (source_parts.hostname or "").removeprefix("www.")
                        and parts.username is None and parts.password is None and not parts.fragment
                        and (parts.query or parts.path == "/index.html" or (source == "public_help" and parts.path not in ("", "/")))
                        and normalized not in seen_urls):
                    records.append((normalized, hostname, extract_features(normalized), source))
                    seen_urls.add(normalized)
            except (TypeError, ValueError):
                continue
    return pd.DataFrame(records, columns=columns)


def verified_navigation_examples(seen_urls: set[str]) -> pd.DataFrame:
    """Load public navigation samples with their original category and source."""
    columns = ["URL", "hostname", "features", "source"]
    if not REAL_NAVIGATION_URLS_PATH.exists():
        return pd.DataFrame(columns=columns)
    fields = ["URL", "source_page", "category"]
    rows = pd.read_csv(REAL_NAVIGATION_URLS_PATH, usecols=fields)
    records = []
    for url, source_page, category in rows[fields].dropna().itertuples(index=False, name=None):
        try:
            normalized = normalize_url(url)
            parts = urlsplit(normalized)
            provenance = urlsplit(source_page)
            hostname = (parts.hostname or "").removeprefix("www.")
            if (category in {"regional", "homepage_alias", "help", "search", "tracking"}
                    and parts.scheme == provenance.scheme == "https" and hostname
                    and hostname == (provenance.hostname or "").removeprefix("www.")
                    and parts.username is None and parts.password is None and not parts.fragment
                    and parts.port in (None, 443) and parts.path and normalized not in seen_urls):
                records.append((normalized, hostname, extract_features(normalized), f"verified_{category}"))
                seen_urls.add(normalized)
        except (TypeError, ValueError):
            continue
    return pd.DataFrame(records, columns=columns)


def navigation_queries(urls):
    """Simulate public query parameters on labeled legitimate addresses."""
    topics = (
        "History of public libraries and educational programs",
        "Documentation and resources for introductory programming courses",
        "Regional travel guides and public transportation schedules",
        "Open access research on machine learning and language translation",
        "Weekly community events and updated student learning resources",
        "University engineering projects and graduate research opportunities",
        "Online catalog of environmental studies and public science projects",
    )
    rng = random.Random(465)
    records = []
    for url, partition, source, variants in urls:
        parts = urlsplit(url)
        if parts.query:
            continue
        hostname = (parts.hostname or "").removeprefix("www.")
        for _ in range(variants):
            topic = rng.choice(topics)
            slug = topic.lower().replace(" ", "-")
            language = rng.choice(("de", "es", "fil", "fr", "ja"))
            fields = rng.choice((
                [("q", topic), ("category", "published-guides"), ("view", "expanded"), ("page", str(rng.randrange(1, 50)))],
                [("sl", "en"), ("tl", language), ("text", topic), ("op", "translate")],
                [("aid", str(rng.randrange(100000, 9999999))), ("label", slug)],
                [("utm_source", "public-newsletter"), ("utm_medium", "email"), ("utm_campaign", slug)],
            ))
            rng.shuffle(fields)
            query = urlencode(fields, quote_via=rng.choice((quote, quote_plus)))
            variant = parts._replace(path=parts.path or "/", query=query).geturl()
            records.append((variant, hostname, extract_features(variant), source, partition))
    return pd.DataFrame(records, columns=["URL", "hostname", "features", "source", "partition"])


def homepage_query_examples(urls: pd.Series, labels: pd.Series, partition_ids, navigation, navigation_split):
    examples = []
    for partition, (indices, size) in enumerate(zip(partition_ids, (4000, 650, 650))):
        legitimate = urls.iloc[indices].loc[labels.iloc[indices].eq(1)]
        homepages = legitimate.sample(n=min(size, len(legitimate)), random_state=465 + partition)
        examples.extend((url, partition, "synthetic_home_query", 1) for url in homepages
                        if urlsplit(url).path in ("", "/"))
    examples.extend((url, partition, "synthetic_alias_query", 32 if partition == 0 else 8)
                    for url, partition in zip(navigation["URL"], navigation_split) if url.endswith("/index.html"))
    return navigation_queries(examples)


def help_query_examples(examples, partitions, seen_urls):
    topics = (
        "recover an account after changing phones and reset a forgotten password",
        "update two factor authentication and verify a new security key",
        "find the account recovery options and unlock a suspended profile",
        "password reset instructions and account recovery verification codes",
        "review security settings and confirm an account email address",
        "change an account password and turn on login alerts",
    )
    rng = random.Random(432)
    rows = []
    for (url, hostname), partition in zip(examples[["URL", "hostname"]].itertuples(index=False, name=None), partitions):
        parts = urlsplit(url)
        if parts.query:
            continue
        for topic in rng.sample(topics, 2):
            query = urlencode({rng.choice(("q", "query", "keywords")): topic})
            variant = parts._replace(query=query).geturl()
            if variant not in seen_urls:
                rows.append((variant, hostname, extract_features(variant), "synthetic_help_query", partition))
                seen_urls.add(variant)
    return pd.DataFrame(rows, columns=["URL", "hostname", "features", "source", "partition"])


def long_url_results(predictions, features, labels, sources):
    """Count model flags for long URLs and for help URLs of any length."""
    is_long = features["url_length"].ge(LONG_URL_LENGTH).to_numpy()
    phishing = labels.eq(0).to_numpy()
    cohorts = {
        "legitimate_sitemap_urls": is_long & sources.eq("sitemap").to_numpy(),
        "synthetic_query_urls": is_long & sources.eq("synthetic_query").to_numpy(),
        "public_navigation_urls": is_long & sources.eq("public_navigation").to_numpy(),
        "synthetic_home_query_urls": is_long & sources.eq("synthetic_home_query").to_numpy(),
        "synthetic_alias_query_urls": is_long & sources.eq("synthetic_alias_query").to_numpy(),
        "public_help_urls": sources.eq("public_help").to_numpy(),
        "synthetic_help_query_urls": sources.eq("synthetic_help_query").to_numpy(),
        "phishing_urls": is_long & phishing,
    }
    for category in ("regional", "homepage_alias", "help", "search", "tracking"):
        group = f"verified_{category}"
        cohorts[group] = sources.eq(group).to_numpy()
    return {
        name: {"total": int(mask.sum()), "flagged": int((predictions[mask] == 0).sum())}
        for name, mask in cohorts.items()
    }


def choose_domain_disjoint_holdout(X, y, groups, seed):
    splitter = GroupShuffleSplit(n_splits=15, test_size=0.20, random_state=seed)
    for train_ids, test_ids in splitter.split(X, y, groups):
        if y.iloc[train_ids].nunique() == 2 and y.iloc[test_ids].nunique() == 2:
            return train_ids, test_ids
    raise ValueError("Cannot create a domain-disjoint split with both classes.")


def main(reference_path: Path | None = None):
    csv_path = find_csv()
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    print("\n🛡️ PHISHGUARD — MODEL TRAINING")
    print("Dataset:", csv_path)
    print(f"Extracting {len(FEATURE_NAMES)} URL-only features...")
    X, y, groups, account_paths, urls, audit = load_dataset(csv_path)
    development_idx, test_idx = choose_domain_disjoint_holdout(X, y, groups, seed=42)
    fit_idx, validation_idx = choose_domain_disjoint_holdout(
        X.iloc[development_idx], y.iloc[development_idx], groups.iloc[development_idx], seed=43,
    )
    train_idx = development_idx[fit_idx]
    validation_idx = development_idx[validation_idx]
    partitions = [set(groups.iloc[idx]) for idx in (train_idx, validation_idx, test_idx)]
    sources = pd.Series("PhiUSIIL", index=X.index)
    original_urls = set(urls)
    supplement = load_legitimate_examples(original_urls)
    supplement_split = supplement_partitions(supplement, partitions)
    seen_urls = original_urls | set(supplement["URL"])
    navigation = public_examples(LEGITIMATE_QUERY_URLS_PATH, seen_urls, "public_navigation")
    known_hosts = [hosts | set(supplement.loc[supplement_split.eq(i), "hostname"]) for i, hosts in enumerate(partitions)]
    navigation_split = supplement_partitions(navigation, known_hosts)
    if not navigation.empty:
        homepage_queries = homepage_query_examples(urls, y, (train_idx, validation_idx, test_idx), navigation, navigation_split)
        homepage_queries = homepage_queries.drop_duplicates("URL")
        homepage_queries = homepage_queries.loc[~homepage_queries["URL"].isin(original_urls | set(supplement["URL"]) | set(navigation["URL"]))]
        homepage_split = homepage_queries.pop("partition")
        supplement = pd.concat([supplement, navigation, homepage_queries], ignore_index=True)
        supplement_split = pd.concat([supplement_split, navigation_split, homepage_split], ignore_index=True)
    seen_urls.update(supplement["URL"])
    help_pages = public_examples(LEGITIMATE_HELP_URLS_PATH, seen_urls, "public_help")
    if not help_pages.empty:
        assigned_hosts = [hosts | set(supplement.loc[supplement_split.eq(i), "hostname"]) for i, hosts in enumerate(partitions)]
        help_split = supplement_partitions(help_pages, assigned_hosts)
        help_queries = help_query_examples(help_pages, help_split, seen_urls)
        help_query_split = help_queries.pop("partition")
        supplement = pd.concat([supplement, help_pages, help_queries], ignore_index=True)
        supplement_split = pd.concat([supplement_split, help_split, help_query_split], ignore_index=True)
    seen_urls.update(supplement["URL"])
    verified = verified_navigation_examples(seen_urls)
    if not verified.empty:
        assigned_hosts = [hosts | set(supplement.loc[supplement_split.eq(i), "hostname"]) for i, hosts in enumerate(partitions)]
        verified_split = supplement_partitions(verified, assigned_hosts)
        supplement = pd.concat([supplement, verified], ignore_index=True)
        supplement_split = pd.concat([supplement_split, verified_split], ignore_index=True)
    if not supplement.empty:
        supplement_idx = supplement.index.to_numpy() + len(X)
        train_idx = list(train_idx) + supplement_idx[supplement_split.eq(0)].tolist()
        validation_idx = list(validation_idx) + supplement_idx[supplement_split.eq(1)].tolist()
        test_idx = list(test_idx) + supplement_idx[supplement_split.eq(2)].tolist()
        X = pd.concat([X, pd.DataFrame.from_records(supplement["features"], columns=FEATURE_NAMES)], ignore_index=True)
        y = pd.concat([y, pd.Series(1, index=supplement.index)], ignore_index=True)
        groups = pd.concat([groups, supplement["hostname"]], ignore_index=True)
        supplement_accounts = supplement["URL"].map(lambda url: bool(ACCOUNT_PATH.search(urlsplit(url).path)))
        account_paths = pd.concat([account_paths, supplement_accounts], ignore_index=True)
        sources = pd.concat([sources, supplement["source"]], ignore_index=True)
        audit["legitimate_url_supplement"] = {
            "csv_filename": LEGITIMATE_URLS_PATH.name,
            "source": "HTTPS URLs from public sitemaps and verified navigation examples. Synthetic query variants are tracked separately.",
            "records_by_split_and_source": {
                name: {source: int(count) for source, count in supplement.loc[supplement_split.eq(index), "source"].value_counts().items()}
                for index, name in enumerate(("train", "validation", "test"))
            },
            "long_url_cutoff": LONG_URL_LENGTH,
        }
        if not navigation.empty:
            audit["legitimate_url_supplement"]["navigation_csv_filename"] = LEGITIMATE_QUERY_URLS_PATH.name
        if not help_pages.empty:
            audit["legitimate_url_supplement"]["help_csv_filename"] = LEGITIMATE_HELP_URLS_PATH.name
        if not verified.empty:
            audit["legitimate_url_supplement"]["verified_navigation_csv_filename"] = REAL_NAVIGATION_URLS_PATH.name
        partitions = [set(groups.iloc[idx]) for idx in (train_idx, validation_idx, test_idx)]
    for index, hosts in enumerate(partitions):
        if any(hosts & previous for previous in partitions[:index]):
            raise RuntimeError("Hostname groups overlap between splits.")
    X_train, X_test = X.iloc[train_idx], X.iloc[test_idx]
    y_train, y_test = y.iloc[train_idx], y.iloc[test_idx]
    X_validation, y_validation = X.iloc[validation_idx], y.iloc[validation_idx]
    train_accounts = account_paths.iloc[train_idx] & y_train.eq(1)
    validation_accounts = account_paths.iloc[validation_idx] & y_validation.eq(1)
    test_accounts = account_paths.iloc[test_idx] & y_test.eq(1)
    audit.update({
        "split_method": "GroupShuffleSplit by hostname with leading www removed; separate validation and test",
        "train_records": len(train_idx),
        "validation_records": len(validation_idx),
        "validation_unique_hosts": len(partitions[1]),
        "test_records": len(test_idx),
        "train_unique_hosts": int(groups.iloc[train_idx].nunique()),
        "test_unique_hosts": int(groups.iloc[test_idx].nunique()),
        "training_timestamp_utc": datetime.now(timezone.utc).isoformat(),
    })
    print("Records:", len(X),
          "| Train:", len(train_idx), "| Test:", len(test_idx))

    def original_features():
        return make_column_transformer(("passthrough", BASE_FEATURE_NAMES))

    def gradient_boosting():
        return HistGradientBoostingClassifier(
            max_iter=250, max_leaf_nodes=31, learning_rate=0.12, random_state=42,
            early_stopping=False,
        )

    weighted_name = "Gradient Boosting (account-weighted)"
    long_weighted_name = "Gradient Boosting (long-URL weighted)"
    regularized_name = "Gradient Boosting (regularized)"
    baseline_name = "Gradient Boosting (PhiUSIIL only)"
    reference_name = "Previously deployed model"
    navigation_weights = {
        "Gradient Boosting (balanced navigation)": (4.0, 4.0),
        "Gradient Boosting (higher phishing recall)": (4.0, 10.0),
        "Gradient Boosting (higher navigation weight)": (8.0, 10.0),
    }
    help_weights = {"Gradient Boosting (help and search context)": 6.0, "Gradient Boosting (higher help weight)": 12.0}
    verified_weights = {
        "Gradient Boosting (verified navigation)": 8.0,
        "Gradient Boosting (higher verified navigation weight)": 16.0,
    }
    candidates = {
        "Logistic Regression (original features)": make_pipeline(
            original_features(), StandardScaler(),
            LogisticRegression(max_iter=1500, class_weight="balanced", random_state=42),
        ),
        "Random Forest (original features)": make_pipeline(
            original_features(),
            RandomForestClassifier(
                n_estimators=120, min_samples_leaf=3,
                class_weight="balanced_subsample", random_state=42, n_jobs=4,
            ),
        ),
        "Gradient Boosting (expanded features)": gradient_boosting(),
        regularized_name: HistGradientBoostingClassifier(
            max_iter=420, max_leaf_nodes=63, min_samples_leaf=25, l2_regularization=0.5,
            learning_rate=0.08, random_state=42, early_stopping=False,
        ),
        "Gradient Boosting (hostname features)": make_pipeline(
            make_column_transformer(("passthrough", HOSTNAME_FEATURES)), gradient_boosting(),
        ),
    }
    if train_accounts.any():
        candidates[weighted_name] = gradient_boosting()
    if not supplement.empty:
        candidates[baseline_name] = clone(candidates[regularized_name])
        candidates[long_weighted_name] = clone(candidates[regularized_name])
    if not navigation.empty:
        candidates.update({name: clone(candidates[regularized_name]) for name in navigation_weights})
    if not help_pages.empty:
        candidates.update({name: clone(candidates[regularized_name]) for name in help_weights})
    if not verified.empty:
        candidates.update({name: clone(candidates[regularized_name]) for name in verified_weights})
    reference_features = FEATURE_NAMES
    if reference_path is not None:
        reference = joblib.load(reference_path)
        reference_schemas = {FEATURE_VERSION: FEATURE_NAMES, LEGACY_FEATURE_VERSION: LEGACY_FEATURE_NAMES}
        reference_features = reference_schemas.get(reference["feature_version"])
        if reference_features is None or reference["feature_names"] != reference_features:
            raise ValueError("Reference model and URL features are incompatible.")
        candidates[reference_name] = reference["model"]
    train_original = sources.iloc[train_idx].eq("PhiUSIIL")
    validation_sources = sources.iloc[validation_idx]
    test_sources = sources.iloc[test_idx]
    validation_f1 = {}
    validation_account_flags = {}
    validation_phishing_recall = {}
    validation_long_urls = {}
    prediction_features = {baseline_name: LEGACY_FEATURE_NAMES, reference_name: reference_features}
    for name, algorithm in candidates.items():
        print(f"Training: {name} ...", flush=True)
        if name == reference_name:
            pass
        elif name == weighted_name:
            weights = train_accounts.map({True: ACCOUNT_WEIGHT, False: 1.0})
            algorithm.fit(X_train, y_train, sample_weight=weights)
        elif name == baseline_name:
            algorithm.fit(X_train.loc[train_original, LEGACY_FEATURE_NAMES], y_train.loc[train_original])
        elif name == long_weighted_name:
            long_legitimate = ~train_original & X_train["url_length"].ge(LONG_URL_LENGTH)
            weights = long_legitimate.map({True: LONG_URL_WEIGHT, False: 1.0})
            algorithm.fit(X_train, y_train, sample_weight=weights)
        elif name in navigation_weights or name in help_weights or name in verified_weights:
            train_sources = sources.iloc[train_idx]
            is_long = X_train["url_length"].ge(LONG_URL_LENGTH)
            navigation_weight, phishing_weight = navigation_weights.get(name, (4.0, 10.0))
            weights = pd.Series(1.0, index=X_train.index)
            weights.loc[~train_original & is_long] = LONG_URL_WEIGHT
            weights.loc[train_sources.isin(["public_navigation", "synthetic_home_query", "synthetic_alias_query"])] = navigation_weight
            if name in help_weights or name in verified_weights:
                weights.loc[train_sources.isin(["public_help", "synthetic_help_query"])] = help_weights.get(name, 6.0)
            if name in verified_weights:
                weights.loc[train_sources.str.startswith("verified_")] = verified_weights[name]
            weights.loc[y_train.eq(0) & is_long] = phishing_weight
            algorithm.fit(X_train, y_train, sample_weight=weights)
        else:
            algorithm.fit(X_train, y_train)
        predicted = algorithm.predict(X_validation.loc[:, prediction_features.get(name, FEATURE_NAMES)])
        validation_f1[name] = f1_score(y_validation, predicted, average="macro")
        validation_account_flags[name] = int((predicted[validation_accounts.to_numpy()] == 0).sum())
        validation_phishing_recall[name] = float(recall_score(y_validation, predicted, pos_label=0))
        validation_long_urls[name] = long_url_results(predicted, X_validation, y_validation, validation_sources)
    selection_pool = [name for name in candidates if name not in {reference_name, baseline_name}]
    selection_criterion = "Highest validation macro F1 before evaluating the separate test set"
    if baseline_name in candidates:
        recall_reference = reference_name if reference_name in candidates else baseline_name
        baseline_recall = validation_phishing_recall[recall_reference]
        baseline_long = validation_long_urls[baseline_name]
        reference_long = validation_long_urls[recall_reference]
        long_cohorts = ("legitimate_sitemap_urls", "synthetic_query_urls", "synthetic_home_query_urls")
        phishing_cohort = validation_long_urls[recall_reference]["phishing_urls"]
        minimum_long_phishing = phishing_cohort["flagged"] - phishing_cohort["total"] * 0.01
        verified_cohorts = ("verified_regional", "verified_homepage_alias", "verified_help", "verified_search", "verified_tracking")
        reference_verified = sum(reference_long[cohort]["flagged"] for cohort in verified_cohorts)
        improved = [
            name for name in selection_pool
            if validation_phishing_recall[name] >= baseline_recall - 0.01
            and validation_long_urls[name]["phishing_urls"]["flagged"] >= minimum_long_phishing
            and all(validation_long_urls[name][cohort]["flagged"] < baseline_long[cohort]["flagged"]
                    for cohort in long_cohorts if baseline_long[cohort]["total"])
            and all(validation_long_urls[name][cohort]["flagged"] <= reference_long[cohort]["flagged"]
                    for cohort in ("public_help_urls", "synthetic_help_query_urls"))
            and (not reference_verified or sum(validation_long_urls[name][cohort]["flagged"] for cohort in verified_cohorts) < reference_verified)
        ]
        if improved:
            selection_pool = improved
            selection_criterion += " among models that reduced long-URL and verified-navigation false flags, did not increase help URL false flags, and kept overall and long-URL phishing recall within one percentage point of the reference on validation"
    winner_name = max(selection_pool, key=validation_f1.get)
    winner = candidates[winner_name]
    records = []
    details = {}
    for name, algorithm in candidates.items():
        pred = algorithm.predict(X_test.loc[:, prediction_features.get(name, FEATURE_NAMES)])
        scores = {
            "Model": name,
            "Accuracy": float(accuracy_score(y_test, pred)),
            "Precision": float(precision_score(y_test, pred, pos_label=0, zero_division=0)),
            "Recall": float(recall_score(y_test, pred, pos_label=0, zero_division=0)),
            "Phishing F1": float(f1_score(y_test, pred, pos_label=0, zero_division=0)),
            "Macro F1": float(f1_score(y_test, pred, average="macro", zero_division=0)),
        }
        print(pd.Series(scores).to_string())
        records.append(scores)
        details[name] = {
            "confusion_matrix_labels_0_1": confusion_matrix(y_test, pred, labels=[0, 1]).tolist(),
            "legitimate_account_paths": {
                "total": int(test_accounts.sum()),
                "flagged": int((pred[test_accounts.to_numpy()] == 0).sum()),
            },
            "long_url_evaluation": long_url_results(pred, X_test, y_test, test_sources),
            "phiusiil_test_accuracy": float(accuracy_score(
                y_test.loc[test_sources.eq("PhiUSIIL")], pred[test_sources.eq("PhiUSIIL").to_numpy()],
            )),
            "classification_report": classification_report(
                y_test, pred, labels=[0, 1], target_names=["Phishing", "Legitimate"],
                zero_division=0, output_dict=True,
            ),
        }

    comparison = pd.DataFrame(records).sort_values("Macro F1", ascending=False)
    winner_scores = comparison.set_index("Model").loc[winner_name]
    audit["best_model"] = winner_name
    audit["best_model_macro_f1"] = float(winner_scores["Macro F1"])
    audit["model_selection_criterion"] = selection_criterion
    audit["validation_macro_f1"] = validation_f1
    audit["validation_phishing_recall"] = validation_phishing_recall
    audit["validation_long_url_evaluation"] = validation_long_urls
    audit["account_path_evaluation"] = {
        "definition": "Legitimate URLs with a login, account, auth, mail, or inbox term in the path",
        "candidate_sample_weight": ACCOUNT_WEIGHT if weighted_name in candidates else None,
        "train_examples": int(train_accounts.sum()),
        "validation_examples": int(validation_accounts.sum()),
        "validation_flagged_by_model": validation_account_flags,
    }
    audit["caution"] = "Raw model scores are not calibrated probabilities or safety guarantees."

    feature_importance = None
    if hasattr(winner, "feature_importances_"):
        feature_importance = {
            name: float(importance)
            for name, importance in zip(FEATURE_NAMES, winner.feature_importances_)
        }
    bundle = {
        "model": winner,
        "model_name": winner_name,
        "feature_names": FEATURE_NAMES,
        "feature_version": FEATURE_VERSION,
        "class_names": {0: "Potentially phishing", 1: "Likely legitimate"},
        "dataset_name": csv_path.name,
        "evaluation": {k: float(v) for k, v in winner_scores.items()},
        "dataset_audit": audit,
        "feature_importance": feature_importance,
    }
    joblib.dump(bundle, MODEL_DIR / "phishguard_model.joblib")
    comparison.to_csv(RESULTS_DIR / "model_comparison.csv", index=False)
    with (RESULTS_DIR / "training_report.json").open("w", encoding="utf-8") as output:
        json.dump({"dataset_audit": audit, "evaluation": details}, output, indent=2)
    print("\nBest model:", winner_name)
    print("Saved: models/phishguard_model.joblib")
    print("Saved: results/model_comparison.csv")
    print("Saved: results/training_report.json")
    print("Start the app using START_PHISHGUARD.bat (Windows) or python -m streamlit run app/app.py")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference-model", type=Path, help="Trusted model bundle used as a held-out comparison.")
    main(parser.parse_args().reference_model)
