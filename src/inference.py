"""Offline inference helpers for PhishGuard. No URL is requested or visited."""
from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import NamedTuple
from urllib.parse import SplitResult, parse_qsl, urlsplit
import pandas as pd
from src.age_rating import AGE_RATING_LABELS
from src.page_scan import inspection_limit_notice
from src.site_categories import url_category_signals
from src.url_features import FEATURE_NAMES, explain_url_signals, extract_features, normalize_url


GOOGLE_SERVICE_HOSTS = {
    "gmail.com": "Gmail",
    "mail.google.com": "Gmail",
    "accounts.google.com": "Google Accounts",
    "workspace.google.com": "Google Workspace",
}
BOOKING_SERVICE_HOSTS = frozenset({"booking.com", "www.booking.com"})
MSN_SERVICE_HOSTS = frozenset({"msn.com", "www.msn.com"})
CHATGPT_SERVICE_HOSTS = frozenset({"chatgpt.com"})
SCIKIT_LEARN_DOC_HOSTS = frozenset({"scikit-learn.org"})
APPS_SCRIPT_HOSTS = frozenset({"script.google.com", "script.googleusercontent.com", "accounts.google.com"})
SERVICE_REDIRECT_HOSTS = {
    "Booking.com": BOOKING_SERVICE_HOSTS,
    "MSN": MSN_SERVICE_HOSTS,
    "ChatGPT": CHATGPT_SERVICE_HOSTS,
    "scikit-learn documentation": SCIKIT_LEARN_DOC_HOSTS,
}
KNOWN_ROUTE_MAX_RISK = 0.05
INSPECTION_WARNING_MIN_RISK = 0.90
SAFE_SCORE_MAX = 0.05


class RiskAssessment(NamedTuple):
    score: float | None
    verdict: str
    inspection_warning: bool
    outside_service: bool
    inspection_status: str
    safety_level: str

    @property
    def displayed_score(self) -> str:
        return format_model_score(self.score) if self.score is not None else "Unavailable"

    @property
    def safety_label(self) -> str:
        return {
            "Safe": "Safe",
            "Low phishing risk": "Use caution",
            "High phishing risk": "Unsafe",
            "Undetermined": "Inconclusive",
        }[self.safety_level]


def url_only_risk_score(scan: dict) -> float:
    score = scan["score"]
    return min(score, KNOWN_ROUTE_MAX_RISK) if scan.get("recognized_service_route") else score


def assess_risk(scan: dict) -> RiskAssessment:
    page_check = scan.get("page_check") or {}
    redirects = page_check.get("redirects", [])
    recognized_route = scan.get("recognized_service_route", False)
    publisher_unverified = scan.get("apps_script_publisher_unverified", False)
    service_hosts = APPS_SCRIPT_HOSTS if publisher_unverified else SERVICE_REDIRECT_HOSTS.get(
        scan.get("recognized_service"), GOOGLE_SERVICE_HOSTS,
    )
    outside_service = (recognized_route or publisher_unverified) and any(
        urlsplit(hop["destination"]).hostname not in service_hosts for hop in redirects
    )
    inspection_warning = outside_service or bool(page_check.get("warning")) or any(
        hop["https_downgraded"] for hop in redirects
    )
    incomplete = "reason" in page_check or bool(page_check.get("truncated"))
    if incomplete:
        inspection_status = "Incomplete"
    elif page_check:
        inspection_status = "Completed"
    else:
        inspection_status = "Not requested"
    score = url_only_risk_score(scan)
    verdict = scan["verdict"]
    if inspection_warning:
        score = max(scan["score"], INSPECTION_WARNING_MIN_RISK)
        verdict = "Webpage warning detected"
    elif incomplete or publisher_unverified:
        if incomplete:
            score = None
        verdict = "Apps Script publisher unverified" if publisher_unverified else "Incomplete check"

    if inspection_warning:
        safety_level = "High phishing risk"
    elif publisher_unverified:
        safety_level = "Undetermined"
    elif scan["prediction"] == 0 and not recognized_route:
        safety_level = "High phishing risk"
    elif incomplete:
        safety_level = "Undetermined"
    elif score is not None and score <= SAFE_SCORE_MAX and not scan.get("observations"):
        safety_level = "Safe"
    else:
        safety_level = "Low phishing risk"
    return RiskAssessment(score, verdict, inspection_warning, outside_service, inspection_status, safety_level)


class SiteIndicator(NamedTuple):
    category: str
    status: str
    evidence: str


def assess_site_indicators(scan: dict) -> list[SiteIndicator]:
    page_check = scan.get("page_check") or {}
    url_signals = url_category_signals(scan["normalized_url"])
    page_signals = page_check.get("content_categories", ())
    indicators = []
    for key, category, possible in (
        ("gambling", "Gambling", "Possible gambling"),
        ("adult", "NSFW / adult", "Possible adult content"),
        ("scam", "Scam", "Possible scam"),
    ):
        evidence = []
        status = possible
        if key in url_signals:
            evidence.append("The hostname or URL path includes a related term.")
        if key in page_signals:
            evidence.append("The page title or description contains a related phrase.")
        if key == "adult" and page_check.get("age_rating") == "adult_rating":
            status = "Declared adult rating"
            evidence.append("The page labels itself as adult content.")
        if key == "scam":
            if scan["prediction"] == 0 and not scan.get("recognized_service_route"):
                evidence.append("The URL model flagged a possible phishing attempt.")
            if page_check.get("warning"):
                evidence.append("Webpage inspection flagged a credential form.")
        indicators.append(SiteIndicator(
            category, status if evidence else "No signals found", " ".join(evidence),
        ))
    return indicators


def recognized_service_identity(parts: SplitResult) -> tuple[str | None, str | None]:
    """Recognize exact provider hosts and a narrow set of navigation routes."""
    if (parts.scheme != "https" or parts.username is not None or parts.password is not None
            or parts.port not in (None, 443)):
        return None, None
    host = parts.hostname or ""
    path = parts.path or "/"
    if host in SCIKIT_LEARN_DOC_HOSTS:
        reference = re.fullmatch(
            r"/(?:stable|[0-9]+\.[0-9]+(?:\.[0-9]+)?)/modules/generated/"
            r"(sklearn(?:\.[A-Za-z_][A-Za-z0-9_]*)+)\.html",
            path,
        )
        recognized = (
            reference is not None and not parts.query
            and (not parts.fragment or re.fullmatch(
                re.escape(reference[1]) + r"(?:\.[A-Za-z_][A-Za-z0-9_]*)?", parts.fragment
            ))
        )
        return "scikit-learn documentation", "Recognized scikit-learn API reference" if recognized else None

    if host in CHATGPT_SERVICE_HOSTS:
        conversation = (
            not parts.query and not parts.fragment
            and re.fullmatch(r"/c/[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", path)
        )
        return "ChatGPT", "Recognized ChatGPT conversation link" if conversation else None

    if host in MSN_SERVICE_HOSTS:
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        params = dict(pairs)
        homepage = (
            path in {"/en-ph", "/en-ph/"} and not parts.fragment
            and len(pairs) == len(params) and params.keys() <= {"ocid", "pc", "cvid", "ei"}
            and params.get("ocid", "msedgntp") == "msedgntp"
            and params.get("pc", "ASTS") == "ASTS"
            and ("cvid" not in params or re.fullmatch(r"[0-9a-fA-F]{32}", params["cvid"]))
            and ("ei" not in params or re.fullmatch(r"[0-9]{1,5}", params["ei"]))
        )
        return "MSN", "Recognized MSN Philippines homepage" if homepage else None

    if host in BOOKING_SERVICE_HOSTS:
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        params = dict(pairs)
        homepage = (
            path in {"/", "/index.html"} and not parts.fragment
            and len(pairs) == len(params) and params.keys() <= {"aid", "label"}
            and re.fullmatch(r"[0-9]{1,20}", params.get("aid", "0"))
            and re.fullmatch(r"[A-Za-z0-9_-]{1,200}", params.get("label", "x"))
        )
        return "Booking.com", "Recognized Booking.com homepage" if homepage else None

    service = GOOGLE_SERVICE_HOSTS.get(host)
    if service is None:
        return None, None

    if host == "workspace.google.com":
        gmail_path = re.fullmatch(r"(?:/intl/[a-z]{2,3}(?:-[A-Za-z0-9]{2,8}){0,2})?/(?:products/)?gmail/?", path)
        recognized = gmail_path and not parts.query and not parts.fragment
        return service, "Recognized Gmail page" if recognized else None

    params = parse_qsl(parts.query, keep_blank_values=True)
    if host == "gmail.com":
        recognized = path == "/" and not parts.query and not parts.fragment
    elif host == "mail.google.com":
        known_path = path == "/" or re.fullmatch(r"/mail(?:/u/[0-9]+)?/?", path)
        known_fragment = not parts.fragment or re.fullmatch(
            r"(?:inbox|starred|snoozed|sent|drafts|all|spam|trash|important)(?:/[A-Za-z0-9_-]+)?",
            parts.fragment,
        )
        account_params = dict(params)
        known_params = (
            len(params) == len(account_params)
            and account_params.keys() <= {"authuser", "ogbl"}
            and account_params.get("ogbl", "") == ""
            and re.fullmatch(r"[0-9]+", account_params.get("authuser", "0"))
        )
        recognized = known_path and known_fragment and known_params
    else:
        recognized = (
            path in {"/", "/signin", "/ServiceLogin", "/v3/signin/identifier", "/v3/signin/accountchooser"}
            and not parts.fragment and (not parts.query or params == [("service", "mail")])
        )
    return service, f"Recognized {service} page" if recognized else None


def is_apps_script_deployment(parts: SplitResult) -> bool:
    """Identify a Google-hosted deployment whose publisher still needs verification."""
    if (parts.scheme != "https" or parts.hostname != "script.google.com"
            or parts.username is not None or parts.password is not None
            or parts.port not in (None, 443) or parts.fragment):
        return False
    if not re.fullmatch(r"/(?:a/macros/(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+|macros)/s/[A-Za-z0-9_-]+/exec/?", parts.path):
        return False
    if not parts.query:
        return True
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    return (
        len(pairs) == 1 and pairs[0][0] == "fbclid"
        and re.fullmatch(r"[A-Za-z0-9_-]{1,256}", pairs[0][1]) is not None
    )


def embedded_query_links(parts: SplitResult) -> list[dict[str, str]]:
    """Identify link-valued query parameters without resolving or visiting them."""
    links = []
    for parameter, value in parse_qsl(parts.query):
        candidate = value.strip()
        if candidate.startswith("//"):
            candidate = f"{parts.scheme}:{candidate}"
        if not candidate.lower().startswith(("http://", "https://")):
            continue
        try:
            target = urlsplit(normalize_url(candidate))
        except ValueError:
            continue
        links.append({
            "parameter": parameter,
            "hostname": target.hostname or "",
            "relation": "Same hostname" if target.hostname == parts.hostname else "Different hostname",
        })
    return links


def analyze_url(model, raw_url: str) -> dict:
    normalized = normalize_url(raw_url)
    features = extract_features(normalized)
    values = pd.DataFrame([features], columns=FEATURE_NAMES)
    classes = [int(c) for c in model.classes_]
    if 0 not in classes or 1 not in classes:
        raise ValueError("The model must have classes 0 and 1.")
    prediction = int(model.predict(values)[0])
    score = float(model.predict_proba(values)[0][classes.index(0)])
    if prediction not in (0, 1):
        raise ValueError("Unexpected model prediction class.")
    parts = urlsplit(normalized)
    service, service_verdict = recognized_service_identity(parts)
    model_verdict = "Potentially phishing" if prediction == 0 else "Likely legitimate"
    return {
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "input_url": raw_url.strip(),
        "normalized_url": normalized,
        "hostname": parts.hostname or "",
        "scheme": parts.scheme.upper(),
        "path": parts.path or "/",
        "query": parts.query or "None",
        "prediction": prediction,
        "verdict": service_verdict or model_verdict,
        "model_verdict": model_verdict,
        "recognized_service": service,
        "recognized_service_route": service_verdict is not None,
        "apps_script_publisher_unverified": is_apps_script_deployment(parts),
        "score": max(0.0, min(1.0, score)),
        "observations": explain_url_signals(normalized),
        "embedded_links": embedded_query_links(parts),
        "features": features,
        "protocol_assumed": "://" not in raw_url,
    }


def format_model_score(score: float) -> str:
    """Keep a rounded display from implying certainty at either endpoint."""
    if score > 0.999:
        return ">99.9%"
    if score < 0.001:
        return "<0.1%"
    return f"{score:.1%}"


def explain_risk_score(scan: dict, assessment: RiskAssessment) -> list[str]:
    features = scan["features"]
    model_score = format_model_score(scan["score"])
    model_class = "potentially phishing" if scan["prediction"] == 0 else "likely legitimate"
    explanation = [
        f"The URL model scored this address {model_score} for phishing. "
        f"It classified the URL as {model_class} after evaluating {len(features)} measurements "
        "together, including the hostname length "
        f"({int(features['hostname_length'])} characters), path depth "
        f"({int(features['path_depth'])} segments), and query parameters "
        f"({int(features['query_pair_count'])} pairs)."
    ]
    if features.get("search_text_account_word_count"):
        explanation.append("A search parameter includes account or security terms. The model measures search text separately from the hostname and path.")
    if scan.get("apps_script_publisher_unverified"):
        explanation.append("Google hosts this web app. Confirm its publisher with the organization that shared it before submitting information.")
    if assessment.inspection_warning:
        explanation.append(
            f"A webpage or redirect warning sets a minimum displayed score of "
            f"{format_model_score(INSPECTION_WARNING_MIN_RISK)}. "
            "See Webpage inspection for the warning."
        )
    elif scan.get("recognized_service_route"):
        service = scan.get("recognized_service") or "service"
        explanation.append(
            f"The HTTPS address matches a recognized {service} page. "
            f"PhishGuard caps its URL-only score at {format_model_score(KNOWN_ROUTE_MAX_RISK)}."
        )

    if assessment.inspection_status == "Incomplete":
        page_check = scan["page_check"]
        reason = page_check.get("reason") or inspection_limit_notice(page_check)
        explanation.append(f"Webpage inspection was incomplete. {reason}")
        if assessment.safety_level == "Undetermined" and not scan.get("apps_script_publisher_unverified"):
            explanation.append(
                "The URL scan did not flag phishing, and the webpage check could not finish. "
                "The displayed percentage covers the URL only."
            )
        elif assessment.score is None and not scan.get("apps_script_publisher_unverified"):
            explanation.append("The URL scan still flagged phishing. The displayed percentage covers the URL only.")
    elif assessment.inspection_status == "Not requested":
        explanation.append("Webpage inspection was off for this scan.")
    if assessment.safety_level == "Safe":
        explanation.append(
            f"The Safe level means the assessed score was {format_model_score(SAFE_SCORE_MAX)} or lower "
            "and the scan raised no phishing alert or visible URL warning."
        )
    elif assessment.safety_level == "Low phishing risk":
        if scan.get("observations"):
            explanation.append("The scan found no strong phishing warning, but the URL showed visible warning signs.")
        else:
            explanation.append(
                f"The scan found no strong phishing warning, but the unrounded score was above the "
                f"{format_model_score(SAFE_SCORE_MAX)} Safe cutoff."
            )
    return explanation


def safe_csv(frame: pd.DataFrame) -> bytes:
    """Escape spreadsheet formula-leading cells when exporting untrusted URLs."""
    data = frame.copy()
    for col in data.select_dtypes(include="object").columns:
        data[col] = data[col].map(
            lambda value: "'" + value if isinstance(value, str)
            and value.lstrip().startswith(("=", "+", "-", "@")) else value
        )
    return data.to_csv(index=False).encode("utf-8-sig")


def plain_text_report(scan: dict, model_name: str) -> str:
    assessment = assess_risk(scan)
    score_explanation = "\n".join(explain_risk_score(scan, assessment))
    site_indicators = "\n".join(
        f"{indicator.category}: {indicator.status}. {indicator.evidence}".rstrip()
        for indicator in assess_site_indicators(scan)
    )
    obs = "\n".join("- " + item for item in scan["observations"])
    if not obs:
        obs = "- No selected lexical warning signs detected."
    embedded = "\n".join(
        f"- {link['parameter']!r}: {link['hostname']} ({link['relation']})"
        for link in scan.get("embedded_links", [])
    ) or "- No web addresses found in query parameters."
    service = scan.get("recognized_service")
    identity_summary = f"Recognized hostname: {service}\n" if service else ""
    content = scan.get("page_check")
    age_rating = AGE_RATING_LABELS.get((content or {}).get("age_rating"), "Not checked.")
    content_summary = "Page not checked."
    if content:
        content_summary = content["status"]
        if "reason" in content:
            content_summary += ". " + content["reason"]
        else:
            content_summary += "\nPage hostname: " + content["hostname"]
            if content["truncated"]:
                content_summary += "\n" + inspection_limit_notice(content)
            if content["findings"]:
                content_summary += "\n" + "\n".join("- " + item for item in content["findings"])
        redirects = content.get("redirects", [])
        if redirects:
            hops = []
            for hop in redirects:
                line = f"- HTTP {hop['status']}: {hop['source']} -> {hop['destination']}"
                if hop["hostname_changed"]:
                    line += " (different hostname)"
                if hop["https_downgraded"]:
                    line += " (HTTPS to HTTP)"
                hops.append(line)
            content_summary += "\n\nHTTP redirects observed\n" + "\n".join(hops)
    return (
        "PHISHGUARD  |  URL ANALYSIS REPORT\n"
        "================================\n"
        f"Generated: {scan['timestamp_utc']}\n"
        f"Submitted URL: {scan['input_url']}\n"
        f"Analyzed URL: {scan['normalized_url']}\n"
        f"Safety result: {assessment.safety_label}\n"
        f"Safety level: {assessment.safety_level}\n"
        f"Classification: {assessment.verdict}\n"
        f"Phishing risk score: {assessment.displayed_score}\n"
        f"URL-only risk score: {format_model_score(url_only_risk_score(scan))}\n"
        f"Webpage inspection: {assessment.inspection_status}\n"
        f"{identity_summary}"
        f"Model classification: {scan.get('model_verdict', scan['verdict'])}\n"
        f"Raw phishing model score: {format_model_score(scan['score'])}\n"
        f"Model: {model_name}\n\n"
        f"WHY THIS SCORE?\n{score_explanation}\n\n"
        f"SITE INDICATORS\n{site_indicators}\n\n"
        "OBSERVABLE URL CHARACTERISTICS (not explanations of the model)\n"
        f"{obs}\n\n"
        f"EMBEDDED LINKS IN QUERY PARAMETERS\n{embedded}\n"
        "A query parameter alone cannot confirm that a redirect occurs.\n\n"
        f"WEBPAGE CONTENT\n{content_summary}\n\n"
        f"18+ CONTENT CHECK\n{age_rating}\n\n"
        "The phishing risk score combines model output and scanner rules.\n"
        "A Safe result reflects the checks performed. Only open links you trust.\n"
        "Scores are screening indicators, not calibrated probabilities.\n"
    )
