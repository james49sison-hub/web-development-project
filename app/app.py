"""PhishGuard URL classifier and optional live HTML scanner."""
from __future__ import annotations

from html import escape
from pathlib import Path
import json
import os
import re
import sqlite3
import sys
from urllib.parse import parse_qsl, urlsplit
from uuid import uuid4

import altair as alt
import joblib
import pandas as pd
import streamlit as st
from tldextract import TLDExtract

ROOT = Path(__file__).resolve().parents[1]
# Streamlit adds the app directory to the import path. The src package is its sibling.
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.age_rating import AGE_RATING_LABELS
from src.inference import (
    RiskAssessment, assess_risk, assess_site_indicators, explain_risk_score, format_model_score,
    plain_text_report, safe_csv, url_only_risk_score,
)
from src.local_scan_history import clear_history, delete_scan, list_scans, save_scan
from src.page_scan import inspection_limit_notice, scan_page
from src.scan_input import analyze_scan_address
from src.url_features import FEATURE_NAMES, FEATURE_VERSION
from src.website_profiles import PAGE_PROFILES, SERVICE_PROFILES, WEBSITE_PROFILES

MODEL_PATH = ROOT / "models" / "phishguard_model.joblib"
RESULTS_PATH = ROOT / "results" / "model_comparison.csv"
REPORT_PATH = ROOT / "results" / "training_report.json"
LOGO_PATH = Path(__file__).with_name("static") / "phishguard-logo.png"
LOGO_URL = f"app/static/{LOGO_PATH.name}"
QR_HERO_URL = "app/static/phishguard-qr-hero.webp"
BROWSER_HISTORY_ENABLED = os.environ.get("VERCEL") == "1"
PUBLIC_QR_SCANNER_URL = "https://web-development-project-bay.vercel.app/?page=qr"
WEBSITE_DOMAIN_EXTRACTOR = TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)
PAGES = ("Home", "URL scanner", "QR Code Scanner", "Compare URLs", "Saved scans", "Safety & help")
EXAMPLE_URL = "https://example.com/account"
SCAN_EXAMPLES = {
    "Low-score baseline": "https://www.wikipedia.org/",
    "Account page pattern": EXAMPLE_URL,
    "HTTP and verification wording": "http://example.org/verify-account",
    "Multiple subdomains": "https://login.verify.account.example.net/",
    "Misleading hostname before @": "https://example.com@example.org/login",
    "IP address in place of a domain": "https://192.0.2.10/signin",
    "Another address inside a query": "https://example.com/continue?next=https%3A%2F%2Fexample.org%2Faccount",
}

st.set_page_config(
    page_title="PhishGuard | Link and QR scanner",
    page_icon=LOGO_PATH,
    layout="wide",
)

style_path = Path(__file__).with_name("style.css")
st.markdown(f"<style>{style_path.read_text(encoding='utf-8')}</style>", unsafe_allow_html=True)


def raw_html(value: str) -> str:
    return escape(str(value), quote=True)


def test_rate(count: int, total: int) -> float | None:
    return count / total if total else None


def section(title: str, subtitle: str):
    st.title(title)
    st.markdown(
        f'<p class="pg-subtitle">{raw_html(subtitle)}</p><div class="pg-heading-rule"></div>',
        unsafe_allow_html=True,
    )


@st.cache_resource(show_spinner="Initializing local classifier...")
def load_bundle(path: str, stamp: int):
    bundle = joblib.load(path)  # Only load the trusted model bundled with this project.
    fields = {"model", "feature_names", "model_name", "feature_version"}
    if not isinstance(bundle, dict) or not fields.issubset(bundle):
        raise ValueError("Incomplete model bundle. Retrain using scripts/TRAIN_MODEL.bat.")
    if bundle["feature_version"] != FEATURE_VERSION or bundle["feature_names"] != FEATURE_NAMES:
        raise ValueError("Model and URL features are incompatible. Retrain the classifier.")
    return bundle


def get_model_bundle() -> dict | None:
    try:
        return load_bundle(str(MODEL_PATH), MODEL_PATH.stat().st_mtime_ns)
    except FileNotFoundError:
        st.error("The trained model is missing. Run scripts/TRAIN_MODEL.bat or restore models/phishguard_model.joblib.")
    except Exception as error:
        st.error("Unable to load the trained model. Ensure the model and feature extractor match.")
        st.caption(str(error))
    return None


def show_model_evaluation(bundle: dict) -> None:
    st.header("Model evaluation")
    model_name = bundle["model_name"]
    audit = bundle.get("dataset_audit", {})
    supplement = audit.get("legitimate_url_supplement")
    if supplement:
        st.write("Held-out results include PhiUSIIL URLs, public links, and synthetic query variants.")
    else:
        st.write("Performance on held-out URLs from the PhiUSIIL dataset.")
    scores=bundle.get("evaluation",{})
    st.markdown(f"**Scanner model** · {model_name}")
    cols=st.columns(3)
    cols[0].metric("Held-out accuracy", f"{scores.get('Accuracy',0):.2%}")
    cols[1].metric("Macro F1",f"{scores.get('Macro F1',0):.2%}")
    cols[2].metric("Test URLs",f"{audit.get('test_records',0):,}")
    st.markdown('<div class="pg-section-title">Model comparison</div>',unsafe_allow_html=True)
    if RESULTS_PATH.exists():
        scores_df=pd.read_csv(RESULTS_PATH)
        for column in scores_df.columns.drop("Model"):
            scores_df[column] = scores_df[column].map("{:.2%}".format)
        st.dataframe(scores_df, hide_index=True, use_container_width=True)
        st.caption("The table reports results on hostname groups held out from training and model selection.")
    else:
        st.warning("Model comparison file missing. Run scripts/TRAIN_MODEL.bat to regenerate it.")
    report = json.loads(REPORT_PATH.read_text(encoding="utf-8")) if REPORT_PATH.exists() else {}
    long_urls = report.get("evaluation", {}).get(model_name, {}).get("long_url_evaluation", {})
    if supplement and long_urls:
        st.subheader("Results for long URLs")
        st.caption(f"Counts for URLs with at least {supplement['long_url_cutoff']} characters in the extracted URL features.")
        cohorts = (
            ("legitimate_sitemap_urls", "Legitimate sitemap URLs", "Incorrectly flagged"),
            ("public_navigation_urls", "Legitimate public navigation URLs", "Incorrectly flagged"),
            ("synthetic_query_urls", "Synthetic legitimate query variants", "Incorrectly flagged"),
            ("synthetic_home_query_urls", "Synthetic legitimate homepage queries", "Incorrectly flagged"),
            ("synthetic_alias_query_urls", "Synthetic legitimate homepage alias queries", "Incorrectly flagged"),
            ("phishing_urls", "Phishing URLs", "Correctly flagged"),
        )
        st.table(pd.DataFrame([
            {"Test group": label, "Result": outcome, "Flagged": f"{long_urls[key]['flagged']:,} / {long_urls[key]['total']:,}"}
            for key, label, outcome in cohorts if key in long_urls and long_urls[key]["total"]
        ]))
        help_cohorts = (
            ("public_help_urls", "Public help URLs"),
            ("synthetic_help_query_urls", "Synthetic help query variants"),
        )
        help_results = [
            {"Test group": label, "Incorrectly flagged": f"{long_urls[key]['flagged']:,} / {long_urls[key]['total']:,}"}
            for key, label in help_cohorts if key in long_urls and long_urls[key]["total"]
        ]
        if help_results:
            st.subheader("Results for help URLs")
            st.table(pd.DataFrame(help_results))
    matrices = {
        name: result["confusion_matrix_labels_0_1"]
        for name, result in report.get("evaluation", {}).items()
        if result.get("confusion_matrix_labels_0_1")
    }
    if matrices:
        st.subheader("Error rates by model")
        error_rates = []
        for name, ((caught, missed), (false_alarms, cleared)) in matrices.items():
            error_rates.extend([
                {"Model": name, "Error": "Phishing URLs missed", "Rate": test_rate(missed, caught + missed)},
                {"Model": name, "Error": "Legitimate URLs flagged", "Rate": test_rate(false_alarms, false_alarms + cleared)},
            ])
        # Keep a shared percentage axis so the two rates can be compared directly.
        chart = alt.Chart(pd.DataFrame(error_rates)).mark_bar().encode(
            x=alt.X("Rate:Q", title="Share of actual class", axis=alt.Axis(format=".0%")),
            y=alt.Y("Model:N", title=None, sort=list(reversed(matrices))),
            color=alt.Color("Error:N", legend=None),
            tooltip=["Model:N", alt.Tooltip("Rate:Q", format=".2%")],
        ).properties(height=104).facet(
            row=alt.Row("Error:N", title=None, sort=["Phishing URLs missed", "Legitimate URLs flagged"])
        )
        with st.container(key="model_error_rates"):
            st.altair_chart(chart, width="stretch")
        st.caption("Misses are measured across actual phishing URLs. False alarms are measured across actual legitimate URLs.")

        st.subheader("Confusion matrix")
        models = list(matrices)
        inspected_model = st.selectbox(
            "Model to inspect", models, index=models.index(model_name) if model_name in matrices else 0
        )
        (caught, missed), (false_alarms, cleared) = matrices[inspected_model]
        phishing_total = caught + missed
        legitimate_total = false_alarms + cleared
        errors, flags = st.columns(2)
        errors.metric("Phishing URLs missed", f"{missed:,} / {phishing_total:,}")
        flags.metric("Legitimate URLs flagged", f"{false_alarms:,} / {legitimate_total:,}")
        matrix_view = st.radio("Matrix display", ("Counts", "Percent of actual class"), horizontal=True)
        if matrix_view == "Counts":
            caught_cell, missed_cell, false_alarm_cell, cleared_cell = (
                f"{count:,}" for count in (caught, missed, false_alarms, cleared)
            )
        else:
            rates = (test_rate(caught, phishing_total), test_rate(missed, phishing_total),
                     test_rate(false_alarms, legitimate_total), test_rate(cleared, legitimate_total))
            caught_cell, missed_cell, false_alarm_cell, cleared_cell = (
                f"{rate:.2%}" if rate is not None else "—" for rate in rates
            )
        st.markdown(
            '<table class="pg-matrix"><thead><tr><th scope="col">Actual class</th>'
            '<th scope="col">Predicted phishing</th><th scope="col">Predicted legitimate</th>'
            '</tr></thead><tbody>'
            f'<tr><th scope="row">Phishing</th><td>{caught_cell}</td>'
            f'<td class="pg-error">{missed_cell}</td></tr>'
            f'<tr><th scope="row">Legitimate</th><td class="pg-error">{false_alarm_cell}</td>'
            f'<td>{cleared_cell}</td></tr></tbody></table>',
            unsafe_allow_html=True,
        )
        account_results = report["evaluation"][inspected_model].get("legitimate_account_paths")
        if account_results is not None:
            if account_results["total"]:
                st.caption(
                    f"Legitimate account-style URLs flagged: {account_results['flagged']:,} "
                    f"of {account_results['total']:,} in the test set."
                )
            else:
                st.caption("The test set has no legitimate account-page paths, so it cannot measure false alarms on signed-in pages.")
    else:
        st.info("Run scripts/TRAIN_MODEL.bat to generate the confusion matrices.")
    if bundle.get("feature_importance"):
        st.subheader("Scanner model feature importance")
        importance=pd.Series(bundle["feature_importance"]).sort_values(ascending=False).head(10)
        st.bar_chart(importance)
        st.caption("Importance is global; it does not explain an individual prediction and does not establish causality.")
    with st.expander("Dataset audit and model methodology"):
        st.json(audit)
    if supplement:
        st.caption("The original PhiUSIIL legitimate examples are homepages. The supplement adds public pages from a limited set of sites and generated query examples. Results measure performance on these test sets.")
    else:
        st.caption("The original PhiUSIIL legitimate examples are homepages. The benchmark measures performance on this dataset.")


def open_page(page: str) -> None:
    st.session_state.current_page = page


def enter_phishguard(page: str) -> None:
    st.session_state.welcome_seen = True
    open_page(page)
    # Treat the QR link as an entry action and use Home on the next reload.
    if st.query_params.get("page") != "home":
        st.query_params["page"] = "home"


@st.cache_resource
def sidebar_navigation_component():
    script = Path(__file__).with_name("sidebar_navigation.js").read_text(encoding="utf-8")
    return st.components.v2.component("sidebar_navigation", js=script)


def load_example(url: str) -> None:
    st.session_state.input_url = url
    st.session_state.check_page_content = False
    st.session_state.latest_scan = None


def local_saved_history_available() -> bool:
    context = getattr(st, "context", None)
    if context is None or not hasattr(context, "ip_address"):
        return False
    headers = context.headers
    host = headers.get("Host", "").lower()
    local_host = re.fullmatch(r"(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]+)?", host)
    forwarded = any(name.lower() == "forwarded" or name.lower().startswith("x-forwarded-") for name in headers)
    # Streamlit uses None for direct loopback connections. Also require a local
    # Host header and reject forwarded requests before exposing shared PC history.
    return bool(local_host) and context.ip_address is None and not forwarded


def save_scan_to_history(scan: dict, source: str, history_available: bool) -> None:
    if not history_available:
        return
    assessment = assess_risk(scan)
    scan_id = scan.setdefault("saved_scan_id", uuid4().hex)
    try:
        save_scan(scan_id, scan["timestamp_utc"], source, scan["hostname"],
                  assessment.verdict, assessment.displayed_score, assessment.inspection_status)
    except (OSError, sqlite3.Error):
        st.warning("The scan finished, but its summary could not be saved. Try Save scan summary below.")
    else:
        scan["saved_to_local_history"] = True


def show_scan_save_status(scan: dict, source: str, history_available: bool) -> None:
    if not history_available:
        return
    if not scan.get("saved_to_local_history"):
        if st.button("Save scan summary", key=f"save_{source}_scan"):
            save_scan_to_history(scan, source, history_available)
    if scan.get("saved_to_local_history"):
        st.caption("Saved to your history.")


@st.cache_resource
def browser_history_component():
    script = Path(__file__).with_name("browser_scan_history.js").read_text(encoding="utf-8")
    return st.components.v2.component(
        "browser_scan_history",
        html='<div class="browser-history"></div>',
        css="""
            .browser-history { font: inherit; color: var(--st-text-color); }
            p { margin: 0; }
            p[role="status"]:empty { display: none; }
            p[role="status"] { font-size: .875rem; }
            ul { list-style: none; padding: 0; margin: .5rem 0; }
            li { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
                gap: .65rem; padding: .75rem 0; border-bottom: 1px solid var(--st-border-color, #d9dee5); }
            li div { overflow-wrap: anywhere; min-width: 0; }
            li p { font-size: .875rem; }
            button { font: inherit; color: inherit; background: transparent;
                border: 1px solid var(--st-border-color, #777); border-radius: 6px;
                padding: .25rem .65rem; cursor: pointer; }
            details { margin-top: .75rem; }
            details p { margin: .5rem 0; }
            summary { cursor: pointer; }
        """,
        js=script,
    )


def save_scan_in_browser(scan: dict, source: str) -> None:
    assessment = assess_risk(scan)
    url_only = assessment.score is None or (scan.get("apps_script_publisher_unverified") and not assessment.inspection_warning)
    browser_history_component()(
        key=f"save_browser_{source}",
        data={"scan": {
            "id": uuid4().hex,
            "timestamp": scan["timestamp_utc"],
            "source": source,
            "hostname": scan["hostname"],
            "safetyLevel": assessment.safety_level,
            "scoreLabel": "URL-only risk score" if url_only else "Phishing risk score",
            "score": format_model_score(url_only_risk_score(scan)) if url_only else assessment.displayed_score,
        }},
    )


def show_webpage_inspection(page_check: dict | None, assessment: RiskAssessment) -> None:
    age_rating = (page_check or {}).get("age_rating")
    redirects = (page_check or {}).get("redirects", [])
    if page_check is None:
        st.info("Page not checked. Enable Check webpage content to inspect its HTML.")
    elif "reason" in page_check:
        st.warning(f"Incomplete webpage inspection. {page_check['reason']}")
    else:
        if page_check["warning"]:
            st.warning(page_check["status"])
        else:
            st.write(page_check["status"])
        st.caption(f"Page checked on {page_check['hostname']}. Static HTML only.")
        for finding in page_check["findings"]:
            st.text(finding)
        if page_check["truncated"]:
            st.warning(inspection_limit_notice(page_check))

    st.subheader("18+ content")
    if age_rating in {"adult_rating", "age_gate"}:
        st.warning(AGE_RATING_LABELS[age_rating])
    else:
        st.caption(AGE_RATING_LABELS.get(age_rating, "Not checked."))
    st.caption("Based on page labels and age prompts in static HTML. This check does not affect the phishing score.")

    if page_check is not None:
        st.subheader("Redirect trace")
        if redirects:
            if assessment.outside_service:
                st.warning("A redirect points outside the expected service hostnames.")
            if any(hop["https_downgraded"] for hop in redirects):
                st.warning("The server directed this scan from HTTPS to unencrypted HTTP.")
            if any(hop["hostname_changed"] for hop in redirects):
                st.info("At least one redirect pointed to a different hostname.")
            st.dataframe(pd.DataFrame([
                {"HTTP status": hop["status"], "From": hop["source"], "Redirect target": hop["destination"]}
                for hop in redirects
            ]), hide_index=True)
            st.caption("Targets are reported as the server sent them, including ones the scanner could not inspect.")
        elif "reason" not in page_check:
            st.caption("The server returned the page without an HTTP redirect.")


def show_score_explanation(scan: dict, assessment: RiskAssessment) -> None:
    publisher_unverified = scan.get("apps_script_publisher_unverified") and not assessment.inspection_warning
    explanation_panel = st.expander("Why this result?") if publisher_unverified else st.container(border=True)
    with explanation_panel:
        if not publisher_unverified:
            st.markdown("**Why this score?**")
        for explanation in explain_risk_score(scan, assessment):
            st.write(explanation)
        if scan["observations"]:
            st.write("Visible URL signals")
            for observation in scan["observations"]:
                st.markdown(f"- {observation}")
        st.caption("The model combines URL features into one score. The percentage is a screening indicator.")


def show_site_indicators(scan: dict, assessment: RiskAssessment) -> None:
    with st.container(border=True):
        st.markdown("**Site indicators**")
        for indicator in assess_site_indicators(scan):
            st.markdown(f"**{indicator.category}** — {indicator.status}")
            if indicator.evidence:
                st.caption(indicator.evidence)
        if assessment.inspection_status == "Not requested":
            st.caption("These indicators use the URL and phishing result. Enable Check webpage content for HTML clues.")
        elif assessment.inspection_status == "Incomplete":
            st.caption("These indicators use the URL and any HTML available before inspection stopped.")
        else:
            st.caption("These indicators use the URL, phishing result, and clues from static HTML.")
        st.caption("Site indicators are separate from the phishing score.")


def show_technical_details(scan: dict) -> None:
    st.write(f"Model classification: {scan.get('model_verdict', scan['verdict'])}")
    st.write(f"Raw model score: {format_model_score(scan['score'])}")
    st.caption("The raw score measures URL patterns. The summary risk score also uses route recognition and webpage warnings. Both scores are screening indicators.")
    st.caption("Measurements used by the URL classifier.")
    st.dataframe(pd.DataFrame([scan["features"]]).T.rename(columns={0: "Value"}))


if not st.session_state.get("welcome_seen", False):
    entry_page = st.query_params.get("page")
    if entry_page == "qr":
        enter_phishguard("QR Code Scanner")
    elif entry_page == "home":
        # A reconnect can carry the browser's existing navigation widget value.
        # A fresh browser load has no widget value and the radio defaults to Home.
        st.session_state.welcome_seen = True

if not st.session_state.get("welcome_seen", False):
    intro, preview = st.columns([1, 1.12], gap="large", vertical_alignment="center")
    with intro:
        st.markdown(
            f'''<section class="pg-intro" aria-labelledby="phishguard-welcome">
                <img class="pg-intro-emblem" src="{LOGO_URL}" alt="">
                <h1 id="phishguard-welcome">PhishGuard</h1>
                <h2>Check before you open.</h2>
                <p>Scan a link or QR code for phishing signals and see which hostname the address points to.</p>
            </section>''',
            unsafe_allow_html=True,
        )
        st.button("Enter PhishGuard", type="primary", key="enter_phishguard",
                  on_click=enter_phishguard, args=("Home",))
    with preview:
        st.markdown(
            f'''<figure class="pg-hero-media pg-intro-media">
                <img src="{QR_HERO_URL}" width="1448" height="1086" alt="A phone camera pointed at a printed QR code">
            </figure>''',
            unsafe_allow_html=True,
        )
    st.stop()


st.markdown(
    f'<div class="pg-logo"><img class="pg-mark" src="{LOGO_URL}" alt="">PhishGuard</div>',
    unsafe_allow_html=True,
)
with st.sidebar:
    st.markdown(
        f'<div class="pg-logo pg-sidebar-brand"><img class="pg-mark" src="{LOGO_URL}" alt="">PhishGuard</div>',
        unsafe_allow_html=True,
    )
    page = st.radio("Navigation", PAGES, label_visibility="collapsed", key="current_page", width="stretch")
    sidebar_navigation_component()(key="sidebar_navigation")

if page == "Home":
    st.markdown(
        f'''<section class="pg-hero">
            <div>
                <h1>Check a link before you <span class="pg-hero-accent">open it.</span></h1>
                <p>PhishGuard looks for phishing patterns in web addresses and links hidden in QR codes.</p>
            </div>
            <figure class="pg-hero-media">
                <img src="{QR_HERO_URL}" width="1448" height="1086" alt="A phone camera pointed at a printed QR code">
            </figure>
        </section>''',
        unsafe_allow_html=True,
    )
    link, qr, compare = st.columns(3, gap="medium")
    for column, tool, page_name, action, icon, description in (
        (link, "link", "URL scanner", "Scan a link", ":material/link:",
         "Paste a web address to see its phishing score and URL signals."),
        (qr, "qr", "QR Code Scanner", "Scan a QR code", ":material/qr_code_scanner:",
         "Use your camera or upload an image to check the address inside it."),
        (compare, "compare", "Compare URLs", "Compare two links", ":material/compare_arrows:",
         "Check the hostnames, paths, and scores side by side."),
    ):
        with column.container(border=True, key=f"home_tool_{tool}", height="stretch"):
            st.markdown(f"### {page_name}")
            st.write(description)
            st.button(action, type="primary" if tool == "link" else "secondary", icon=icon,
                      on_click=open_page, args=(page_name,), width="stretch")
    st.divider()
    st.header("About PhishGuard")
    st.write(
        "PhishGuard is a machine-learning tool that helps you spot phishing links before you open them. "
        "Paste a web address or upload a QR code to see where the link points, its estimated risk, and any warning signs the scanner found."
    )
    st.write(
        "The basic scan analyzes the address without visiting the site. Optional webpage inspection also checks "
        "the page’s HTML for signals such as password forms and reports redirects it observes. "
        "Use the result as one clue when deciding whether to trust a link."
    )
    st.stop()

history_available = not BROWSER_HISTORY_ENABLED and local_saved_history_available()
if history_available and not st.session_state.get("local_history_initialized", False):
    for previous_scan in reversed(st.session_state.get("scan_history", [])):
        save_scan_to_history(previous_scan, "URL", history_available)
    if previous_qr := st.session_state.get("qr_result"):
        save_scan_to_history(previous_qr, "QR", history_available)
    st.session_state.local_history_initialized = True

if page == "Saved scans":
    if BROWSER_HISTORY_ENABLED:
        section("Saved scans", "Review the last 50 URL and QR scans saved in this browser.")
        st.caption("Only hostnames and scan summaries are saved. Use the same browser and site address to see them again.")
        browser_history_component()(key="view_browser_history", data={})
        st.stop()

    section("Saved scans", "Review the URL and QR scan summaries saved on this computer.")
    if not history_available:
        st.info("Open PhishGuard through localhost on the computer running it to view saved scans.")
        st.stop()

    st.caption("Valid scans from localhost save automatically. Each entry stores the hostname and result.")
    try:
        rows = list_scans()
        if rows:
            history = pd.DataFrame([row[1:] for row in rows], columns=[
                "Time (UTC)", "Source", "Hostname", "Classification", "Phishing risk score", "Webpage inspection",
            ])
            st.dataframe(history, hide_index=True)
            st.download_button("Export saved scans", safe_csv(history), "phishguard-saved-scans.csv", "text/csv")
            with st.expander("Delete one scan"):
                scan_labels = {
                    scan_id: f"{source} · {hostname} · {timestamp} · {scan_id[:12]}"
                    for scan_id, timestamp, source, hostname, *_ in rows
                }
                selected_scan = st.selectbox(
                    "Scan to delete", tuple(scan_labels), index=None, format_func=scan_labels.__getitem__,
                )
                if st.button("Delete selected scan", disabled=selected_scan is None) and selected_scan is not None:
                    deleted = delete_scan(selected_scan)
                    st.toast("Scan deleted." if deleted else "That scan was already removed.")
                    st.rerun()
            with st.expander("Clear saved scans"):
                confirmed = st.checkbox("Remove every scan from this saved history")
                if st.button("Clear saved scans", disabled=not confirmed):
                    clear_history()
                    st.rerun()
        else:
            st.info("No saved scans yet. Run a URL or QR scan to save its summary here.")
    except (OSError, sqlite3.Error):
        st.error("The local history database could not be opened or updated.")
    st.stop()

bundle = get_model_bundle()
if bundle is None:
    st.stop()
model, model_name = bundle["model"], bundle["model_name"]

if "latest_scan" not in st.session_state:
    st.session_state.latest_scan = None

if page == "URL scanner":
    section("URL scanner", "Check a web address offline, with an optional webpage inspection.")
    with st.form("single_scan", clear_on_submit=False):
        url = st.text_input(
            "Website URL",
            placeholder=EXAMPLE_URL,
            key="input_url",
            autocomplete="off",
            help="Enter one HTTP or HTTPS URL. A domain such as example.com is treated as HTTPS.",
        )
        check_content = st.checkbox(
            "Check webpage content", key="check_page_content",
            help="Sends a request to the website and inspects its HTML for password-form signals.",
        )
        submitted=st.form_submit_button("Scan URL",type="primary")
    with st.expander("Try an example"):
        example = st.selectbox("Example to try", tuple(SCAN_EXAMPLES))
        example_url = SCAN_EXAMPLES[example]
        st.code(example_url, language=None)
        st.button("Load example", on_click=load_example, args=(example_url,))
    if submitted:
        try:
            result=analyze_scan_address(model,url)
            if check_content:
                with st.spinner("Checking webpage content…"):
                    result["page_check"] = scan_page(result["normalized_url"])
            st.session_state.latest_scan=result
        except ValueError as e:
            st.session_state.latest_scan=None
            st.warning(f"Input problem: {e}")
        except Exception:
            st.session_state.latest_scan=None
            st.error("This link could not be analyzed. Check your model configuration.")
        else:
            save_scan_to_history(result, "URL", history_available)
    scan=st.session_state.latest_scan
    if scan:
        recognized_route = scan.get("recognized_service_route", False)
        page_check = scan.get("page_check")
        assessment = assess_risk(scan)
        publisher_unverified = scan.get("apps_script_publisher_unverified") and not assessment.inspection_warning
        age_rating = (page_check or {}).get("age_rating")
        age_signal_found = age_rating in {"adult_rating", "age_gate"}
        age_status = "Signal found" if age_signal_found else "Unknown" if age_rating else "Not checked"
        result_class = {
            "Unsafe": "risk", "Inconclusive": "incomplete", "Use caution": "caution", "Safe": "safe",
        }[assessment.safety_label]
        if assessment.inspection_warning:
            description = "Review the warning in Webpage inspection."
        elif publisher_unverified:
            description = "Confirm who published this app before sharing information."
        elif assessment.inspection_status == "Incomplete":
            description = None
        elif recognized_route:
            service = raw_html(scan.get("recognized_service") or "service")
            description = f"The HTTPS address matches a recognized {service} page. Only open links you trust."
        elif assessment.safety_label == "Unsafe":
            description = "Verify the destination before sharing personal information."
        elif assessment.safety_label == "Use caution":
            description = "Review the score explanation and verify the destination."
        else:
            description = "No phishing warning was found in the checks performed. Only open links you trust."
        description_html = (
            f'<p class="pg-result-desc">{assessment.verdict}. {description}</p>' if description else ""
        )
        if publisher_unverified:
            score_label = "URL model signal"
            signal = "High" if scan["prediction"] == 0 else "Low"
            score_display = f'<div class="pg-score-number">{signal}</div><p class="pg-result-desc">Score in Technical details</p>'
        elif assessment.score is None:
            score_label = "URL-only risk score"
            score_display = f'<div class="pg-score-number">{raw_html(format_model_score(url_only_risk_score(scan)))}</div>'
        else:
            score_label = "Phishing risk score"
            score_display = (
                f'<div class="pg-score-number">{raw_html(assessment.displayed_score)}</div>'
                '<div class="pg-score-track">'
                f'<div class="pg-score-fill" style="width:{assessment.score * 100:.2f}%"></div></div>'
            )
        st.markdown(
            f'<section class="pg-result pg-result-{result_class}" aria-label="Scan summary">'
            '<div class="pg-report-heading"><div>'
            '<div class="pg-score-label">Scanned hostname</div>'
            f'<div class="pg-report-host">{raw_html(scan["hostname"])}</div>'
            f'<div class="pg-verdict">{assessment.safety_label}</div>'
            f'<p class="pg-result-desc"><strong>Safety level:</strong> {assessment.safety_level}</p>'
            f'{description_html}</div>'
            f'<div class="pg-report-score"><div class="pg-score-label">{score_label}</div>'
            f'{score_display}</div></div>'
            '<dl class="pg-coverage" aria-label="Scan coverage">'
            '<div><dt>URL analysis</dt><dd>Scored</dd></div>'
            f'<div><dt>Webpage inspection</dt><dd>{assessment.inspection_status}</dd></div>'
            f'<div><dt>18+ content</dt><dd>{age_status}</dd></div>'
            '</dl></section>',
            unsafe_allow_html=True,
        )
        show_site_indicators(scan, assessment)
        show_score_explanation(scan, assessment)
        details, webpage, technical = st.tabs(("URL details", "Webpage inspection", "Technical details"))
        with details:
            st.code(scan["normalized_url"], language=None)
            if scan.get("recognized_service"):
                st.caption(f"Recognized hostname for {scan['recognized_service']}.")
            protocol = scan["scheme"] + (" (assumed)" if scan["protocol_assumed"] else "")
            st.markdown(
                '<dl class="pg-anatomy">'
                f'<dt class="pg-anatomy-label">Protocol</dt><dd class="pg-anatomy-value">{raw_html(protocol)}</dd>'
                f'<dt class="pg-anatomy-label">Path</dt><dd class="pg-anatomy-value">{raw_html(scan["path"])}</dd>'
                '</dl>',
                unsafe_allow_html=True,
            )
            st.subheader("URL signals")
            if scan["observations"]:
                for observation in scan["observations"]:
                    st.markdown(f'<div class="pg-observation">{raw_html(observation)}</div>', unsafe_allow_html=True)
            else:
                st.caption("No selected URL warning signs were found.")
            st.caption("These are visible properties of the address.")

            st.subheader("Embedded links")
            embedded = scan.get("embedded_links", [])
            if embedded:
                st.dataframe(
                    pd.DataFrame(embedded).rename(columns={
                        "parameter": "Query parameter", "hostname": "Embedded hostname", "relation": "Hostname match",
                    }),
                    hide_index=True,
                )
                st.caption("A query parameter alone cannot confirm that a redirect occurs.")
            else:
                st.caption("No web addresses found in query parameters.")

        with webpage:
            show_webpage_inspection(page_check, assessment)
        with technical:
            show_technical_details(scan)
        st.download_button(
            "Download scan report",
            data=plain_text_report(scan, model_name),
            file_name="phishguard-scan-report.txt",
            mime="text/plain",
        )
        show_scan_save_status(scan, "URL", history_available)
        if submitted and BROWSER_HISTORY_ENABLED:
            save_scan_in_browser(scan, "URL")

elif page == "QR Code Scanner":
    section("QR Code Scanner", "Identify what a QR code contains and check web links with optional webpage inspection.")
    qr_input = st.radio("Scan with", ("Phone camera", "Upload image"), index=1, horizontal=True, key="qr_input_mode")
    if qr_input == "Phone camera":
        st.caption("Allow camera access, point at the QR code, then tap **Take Photo**. Use **Switch camera** for the rear camera.")
        qr_check_content = st.checkbox(
            "Check webpage content", key="qr_camera_check_content",
            help="When selected before taking the photo, PhishGuard requests the decoded website’s HTML for inspection.",
        )
        qr_image = st.camera_input("Take a photo of the QR code", key="qr_camera", resolution="720p", width=520)
        qr_submitted = qr_image is not None and qr_image.file_id != st.session_state.get("last_qr_camera_file")
        if qr_submitted:
            st.session_state.last_qr_camera_file = qr_image.file_id
    else:
        with st.form("qr_scan"):
            qr_image = st.file_uploader("Upload a PNG or JPEG image (up to 50 MB)", type=["png", "jpg", "jpeg"])
            qr_check_content = st.checkbox(
                "Check webpage content", key="qr_check_content",
                help="Sends a request to the decoded website after you select Scan QR code. Only applies to HTTP and HTTPS links.",
            )
            qr_submitted = st.form_submit_button("Scan QR code", type="primary")

    if qr_submitted:
        st.session_state.qr_result = None
        st.session_state.qr_content = None
        if qr_image is None:
            st.warning("Choose an image containing one QR code.")
        else:
            try:
                from src.qr_scan import classify_qr_payload, decode_qr_payload

                payload = decode_qr_payload(qr_image.getvalue())
                content_type = classify_qr_payload(payload)
                st.session_state.qr_content = (content_type, len(payload))
                if content_type == "Web address":
                    result = analyze_scan_address(model, payload)
                    if qr_check_content:
                        with st.spinner("Checking webpage content…"):
                            result["page_check"] = scan_page(result["normalized_url"])
                    st.session_state.qr_result = result
            except ImportError:
                st.error("QR scanning dependencies are missing. Run START_PHISHGUARD.bat to install them.")
            except ValueError as error:
                st.warning(str(error))
            else:
                if st.session_state.qr_result is not None:
                    save_scan_to_history(st.session_state.qr_result, "QR", history_available)

    if content := st.session_state.get("qr_content"):
        content_type, character_count = content
        st.subheader("QR content")
        type_column, length_column = st.columns(2)
        type_column.metric("Content type", content_type)
        length_column.metric("Decoded characters", character_count)
        if content_type != "Web address":
            st.info("Phishing scoring applies to HTTP and HTTPS links. The contents were not opened.")

    if scan := st.session_state.get("qr_result"):
        st.subheader("Decoded URL")
        st.code(scan["normalized_url"], language=None)
        verdict_column, score_column = st.columns(2)
        assessment = assess_risk(scan)
        publisher_unverified = scan.get("apps_script_publisher_unverified") and not assessment.inspection_warning
        verdict_column.metric("Safety result", assessment.safety_label)
        verdict_column.caption(f"Safety level: {assessment.safety_level}")
        verdict_column.caption(assessment.verdict)
        if assessment.safety_label == "Safe":
            verdict_column.caption("Only open links you trust.")
        if publisher_unverified:
            score_column.metric("URL model signal", "High" if scan["prediction"] == 0 else "Low")
            score_column.caption("Score in Technical details")
        elif assessment.score is None:
            score_column.metric("URL-only risk score", format_model_score(url_only_risk_score(scan)))
        else:
            score_column.metric("Phishing risk score", assessment.displayed_score)
        st.caption(f"Webpage inspection: {assessment.inspection_status}")
        show_site_indicators(scan, assessment)
        show_score_explanation(scan, assessment)

        link_details, webpage, technical = st.tabs(("Link details", "Webpage inspection", "Technical details"))
        with link_details:
            st.table(pd.DataFrame({
                "Detail": ["Hostname", "Protocol", "Path"],
                "Value": [scan["hostname"], scan["scheme"], scan["path"]],
            }).set_index("Detail"))
            if service := scan.get("recognized_service"):
                st.caption(f"Recognized hostname for {service}.")
            st.subheader("URL signals")
            if scan["observations"]:
                for observation in scan["observations"]:
                    st.text(observation)
            else:
                st.caption("No selected URL warning signs were found.")
            if embedded := scan.get("embedded_links"):
                st.subheader("Embedded links")
                st.dataframe(pd.DataFrame(embedded).rename(columns={
                    "parameter": "Query parameter", "hostname": "Embedded hostname", "relation": "Hostname match",
                }), hide_index=True)
                st.caption("A query parameter alone cannot confirm that a redirect occurs.")
        with webpage:
            show_webpage_inspection(scan.get("page_check"), assessment)
        with technical:
            show_technical_details(scan)

        st.download_button(
            "Download QR scan report",
            data=plain_text_report(scan, model_name) + "\nQR CONTENT\nContent type: Web address\n",
            file_name="phishguard-qr-scan-report.txt",
            mime="text/plain",
        )
        show_scan_save_status(scan, "QR", history_available)
        if qr_submitted and BROWSER_HISTORY_ENABLED:
            save_scan_in_browser(scan, "QR")

    with st.expander("Open PhishGuard on your phone"):
        st.write("Scan this code with your phone’s camera to open the online QR scanner over mobile data or Wi-Fi.")
        try:
            from src.qr_scan import make_link_qr

            st.image(make_link_qr(PUBLIC_QR_SCANNER_URL), width=240)
        except ImportError:
            st.error("QR scanning dependencies are missing. Run START_PHISHGUARD.bat to install them.")
        except ValueError as error:
            st.warning(str(error))
        st.link_button("Open online QR scanner", PUBLIC_QR_SCANNER_URL)

elif page == "Compare URLs":
    section("Compare URLs", "Compare two web addresses without visiting either website.")
    with st.form("compare_urls"):
        first_column, second_column = st.columns(2)
        first_url = first_column.text_input("First URL", placeholder="https://example.com")
        second_url = second_column.text_input("Second URL", placeholder="https://example.org")
        compare_submitted = st.form_submit_button("Compare URLs", type="primary")

    if compare_submitted:
        comparison = {}
        for label, url in (("First URL", first_url), ("Second URL", second_url)):
            try:
                comparison[label] = analyze_scan_address(model, url)
            except ValueError as error:
                st.warning(f"{label}: {error}")
        st.session_state.url_comparison = comparison if len(comparison) == 2 else None

    if comparison := st.session_state.get("url_comparison"):
        first_scan, second_scan = comparison.values()
        domains = {
            label: WEBSITE_DOMAIN_EXTRACTOR(scan["hostname"].encode("idna").decode("ascii"))
            for label, scan in comparison.items()
        }
        first_domain, second_domain = (domain.top_domain_under_public_suffix for domain in domains.values())
        if first_scan["normalized_url"] == second_scan["normalized_url"]:
            st.info("Both inputs give the scanner the same address.")
        elif first_scan["hostname"] == second_scan["hostname"]:
            st.info("Both URLs use the same hostname.")
        elif first_domain and first_domain == second_domain:
            st.info("The hostnames differ and belong to the same website domain.")
        elif first_domain and second_domain:
            st.info("The hostnames belong to different website domains.")
        else:
            st.info("The two URLs specify different hostnames.")

        parsed = {label: urlsplit(scan["normalized_url"]) for label, scan in comparison.items()}
        first_parts, second_parts = parsed.values()
        differences = [
            label for label, first, second in (
                ("protocol", first_parts.scheme, second_parts.scheme),
                ("port", first_parts.port, second_parts.port),
                ("path", first_scan["path"], second_scan["path"]),
                ("query string", first_parts.query, second_parts.query),
                ("fragment", first_parts.fragment, second_parts.fragment),
            ) if first != second
        ]
        if differences:
            st.caption(f"The addresses differ in {', '.join(differences)}.")

        details = {}
        for label, scan in comparison.items():
            assessment = assess_risk(scan)
            parts = parsed[label]
            domain = domains[label]
            website_domain = domain.top_domain_under_public_suffix
            protocol = scan["scheme"] + (" (assumed)" if scan["protocol_assumed"] else "")
            if parts.port is not None:
                protocol += f" on port {parts.port}"
            query_pairs = parse_qsl(parts.query, keep_blank_values=True)
            query_names = ", ".join(dict.fromkeys(key or "Unnamed" for key, _ in query_pairs))
            embedded_hosts = "\n".join(
                f"{link['parameter']} → {link['hostname']}" for link in scan["embedded_links"]
            )
            fields = {
                "Safety result": assessment.safety_label,
                "Classification": assessment.verdict,
                "URL-only phishing risk score": assessment.displayed_score,
                "URL signals": "\n".join(scan["observations"]) or "None identified",
                "Hostname": scan["hostname"],
                "Belongs to (website domain)": website_domain or "No public website domain identified",
                "Subdomain": (domain.subdomain or "None") if website_domain else "—",
                "Protocol": protocol,
                "Path": scan["path"],
                "URL length": f"{len(scan['normalized_url']):,} characters",
                "Query parameters": f"{len(query_pairs)} ({query_names})" if query_pairs else "None",
                "Hosts in embedded links": embedded_hosts or "None found",
                "Submitted URL": scan["input_url"],
            }
            details[label] = {field: raw_html(value) for field, value in fields.items()}
            if website_domain:
                hostname_labels = scan["hostname"].split(".")
                domain_start = -(website_domain.count(".") + 1)
                host_domain = ".".join(hostname_labels[domain_start:])
                subdomain = ".".join(hostname_labels[:domain_start])
                prefix_html = f'<span class="pg-host-prefix">{raw_html(subdomain)}.</span>' if subdomain else ""
                details[label]["Hostname"] = (
                    f'{prefix_html}<strong class="pg-domain-highlight">{raw_html(host_domain)}</strong>'
                )
                details[label]["Belongs to (website domain)"] = (
                    f'<strong class="pg-domain-highlight">{raw_html(website_domain)}</strong>'
                )
        rows = "".join(
            f'<tr><th scope="row">{raw_html(field)}</th>'
            f'<td>{details["First URL"][field]}</td>'
            f'<td>{details["Second URL"][field]}</td></tr>'
            for field in details["First URL"]
        )
        st.markdown(
            '<table class="pg-comparison" aria-label="URL comparison"><thead>'
            '<tr><th scope="col">Detail</th><th scope="col">First URL</th>'
            f'<th scope="col">Second URL</th></tr></thead><tbody>{rows}</tbody></table>',
            unsafe_allow_html=True,
        )
        st.subheader("Website details")
        for column, (label, scan) in zip(st.columns(2), comparison.items()):
            hostname, path = scan["hostname"], scan["path"]
            website_domain = domains[label].top_domain_under_public_suffix
            profile = (
                PAGE_PROFILES.get((hostname, path.removesuffix("/")))
                or SERVICE_PROFILES.get(hostname)
                or WEBSITE_PROFILES.get(website_domain)
            )
            with column.container(border=True):
                st.caption(label)
                if profile:
                    name, description, source = profile
                    st.markdown(f"**{name}**")
                    st.text(website_domain or hostname)
                    st.write(description)
                    st.markdown(f"[Official information]({source})")
                else:
                    st.text(website_domain or hostname)
                    st.write("Organization information is unavailable for this address.")
                st.caption("Page path")
                st.text(path)

else:
    section("Safety & help", "How to interpret a scan and verify a link before you use it.")
    st.subheader("Verify a link")
    st.markdown(
        "1. **Read the hostname.** Check for misspellings and unfamiliar domains.\n"
        "2. **Open the service separately.** Use its official app or a saved bookmark.\n"
        "3. **Protect your credentials.** Keep passwords, OTPs, and payment details private."
    )
    with st.expander("What does the phishing score measure?"):
        st.write("The risk score starts with the model's URL-pattern score. Recognized routes lower it, "
                 "and webpage inspection warnings raise it. Use the percentage as a screening indicator.")
    with st.expander("Does PhishGuard open the link?"):
        st.write("The URL score uses address text. With webpage content enabled, PhishGuard requests static HTML and checks for password forms and suspicious submission destinations. It leaves JavaScript and page attachments unopened.")
    with st.expander("Why might a legitimate link be flagged?"):
        st.write("The training dataset has limited variety among legitimate links. "
                 "Legitimate links with unfamiliar patterns can be misclassified.")
    st.divider()
    show_model_evaluation(bundle)
