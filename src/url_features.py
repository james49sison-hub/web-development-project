"""URL-only features used identically in training and prediction.

No DNS lookup, URL fetch, web request, or website content analysis occurs here.
Retrain after ANY change to FEATURE_NAMES or extraction logic.
"""
from __future__ import annotations

from collections import Counter
import ipaddress
import math
import re
from urllib.parse import parse_qsl, unquote, urlsplit, urlunsplit

FEATURE_VERSION = "3.2.0"
LEGACY_FEATURE_VERSION = "3.1.0"
SUSPICIOUS_WORDS = (
    "login", "verify", "update", "secure", "account",
    "banking", "signin", "password", "confirm", "wallet",
)

BASE_FEATURE_NAMES = [
    "url_length", "hostname_length", "dot_count", "hyphen_count",
    "at_count", "question_count", "equal_count", "digit_count",
    "https", "ip_address", "subdomain_count", "suspicious_word_count",
    "path_length", "query_length", "slash_count", "special_char_count",
    "has_port", "has_punycode", "double_slash_in_path", "digit_ratio",
]


LEGACY_FEATURE_NAMES = BASE_FEATURE_NAMES + [
    "has_path", "path_depth", "path_max_segment_length", "path_extension",
    "path_digit_ratio", "path_percent_count", "query_pair_count",
    "hostname_digit_ratio", "hostname_entropy", "hostname_hyphens",
    "hostname_max_label_length", "hostname_vowel_ratio", "hostname_digit_runs",
    "suffix_length", "suffix_com", "suffix_org", "suffix_net", "suffix_other",
    "uses_userinfo", "has_fragment", "longest_hex_run", "path_has_nested_url",
]

FEATURE_NAMES = LEGACY_FEATURE_NAMES + [
    "hostname_account_word_count", "path_account_word_count", "query_key_account_word_count",
    "search_text_account_word_count", "search_text_word_count", "help_or_search_path",
    "decoded_query_has_link",
]

ACCOUNT_TERMS = frozenset((*SUSPICIOUS_WORDS, "accounts", "passwords", "reset", "recovery", "verification"))
SEARCH_FIELDS = frozenset({"q", "query", "keywords", "search", "search_query", "searchterm", "text"})
HELP_PATH_TERMS = frozenset({"help", "support", "search", "docs", "documentation", "faq", "answer"})


def words_in(text: str) -> list[str]:
    return re.findall(r"[a-z]+", text.lower())


def normalize_url(raw_url: str) -> str:
    """Validate URL and add HTTPS only when no protocol is supplied.

    HTTPS is an ASSUMPTION for feature extraction, not a connection test.
    """
    if not isinstance(raw_url, str):
        raise ValueError("Please enter a website URL as text.")
    url = raw_url.strip()
    if not url:
        raise ValueError("Please enter a website URL.")
    if len(url) > 2048:
        raise ValueError("The URL exceeds the 2,048-character limit.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise ValueError("URLs cannot contain spaces or control characters.")
    if url.startswith("//"):
        raise ValueError("Enter a domain, or begin with http:// or https://.")

    # Allow bare domain:port (example.com:8080), but reject javascript: and similar.
    if "://" not in url:
        token = url.split("/", 1)[0].split(":", 1)[0]
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*$", token) and "." not in token and ":" in url:
            raise ValueError("Only HTTP and HTTPS website addresses are supported.")
        url = "https://" + url

    try:
        parsed = urlsplit(url)
        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError("Only HTTP and HTTPS website addresses are supported.")
        hostname = parsed.hostname
        if not hostname:
            raise ValueError("Include a website domain, such as example.com.")
        # This property throws ValueError if the port is malformed or out of range.
        _ = parsed.port
        if parsed.username or parsed.password:
            # Credentials in URLs are suspicious but must be analyzable (e.g. phishing URLs).
            pass
        try:
            ipaddress.ip_address(hostname)
            is_ip = True
        except ValueError:
            is_ip = False
        if not is_ip:
            labels = hostname.split(".")
            if len(labels) < 2 or any(not label for label in labels):
                raise ValueError("Enter a complete domain such as example.com.")
            for label in labels:
                if len(label) > 63 or label.startswith("-") or label.endswith("-"):
                    raise ValueError("Invalid domain label length or hyphen placement.")
                if not re.fullmatch(r"[\w-]+", label, flags=re.UNICODE):
                    raise ValueError("Unsupported characters in website domain.")
    except (ValueError, UnicodeError) as exc:
        # Never expose confusing Python parse errors to an end user.
        if isinstance(exc, ValueError) and str(exc) in (
            "Only HTTP and HTTPS website addresses are supported.",
            "Include a website domain, such as example.com.",
            "Enter a complete domain such as example.com.",
            "Invalid domain label length or hyphen placement.",
            "Unsupported characters in website domain.",
        ):
            raise
        raise ValueError("The URL has an invalid hostname or port.") from exc

    return parsed.scheme.lower() + "://" + url.split("://", 1)[1]


def extract_features(raw_url: str) -> dict[str, float]:
    """Return exactly FEATURE_NAMES, in the same order, for every URL."""
    actual_url = normalize_url(raw_url)
    parts = urlsplit(actual_url)
    # HTTP uses the same root path for an empty path and a single slash.
    # Keep real paths and the submitted URL intact.
    if parts.path == "/":
        actual_url = urlunsplit(parts._replace(path=""))
        parts = urlsplit(actual_url)
    # Dataset artifact: all labeled legitimate examples begin with https://www.
    # Ignore a leading www. in URL-only ML feature measurements so that a
    # site's apex domain and its www form receive the same lexical features.
    # IMPORTANT: the actual URL shown to the user is never modified and
    # www.example.com is NOT asserted to be the same destination as example.com.
    hostname = (parts.hostname or "").lower()
    if hostname.startswith("www."):
        authority = parts.netloc
        if "@" in authority:
            prefix, hostport = authority.rsplit("@", 1)
            new_authority = prefix + "@" + hostport[4:]
        else:
            new_authority = authority[4:]
        url = urlunsplit((parts.scheme, new_authority, parts.path, parts.query, parts.fragment))
        parts = urlsplit(url)
        hostname = (parts.hostname or "").lower()
    else:
        url = actual_url
    try:
        ipaddress.ip_address(hostname)
        uses_ip = 1
    except ValueError:
        uses_ip = 0

    digit_count = sum(ch.isdigit() for ch in url)
    values = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "dot_count": url.count("."),
        "hyphen_count": url.count("-"),
        "at_count": url.count("@"),
        "question_count": url.count("?"),
        "equal_count": url.count("="),
        "digit_count": digit_count,
        "https": int(parts.scheme == "https"),
        "ip_address": uses_ip,
        "subdomain_count": 0 if uses_ip else max(0, len(hostname.split(".")) - 2),
        "suspicious_word_count": sum(word in url.lower() for word in SUSPICIOUS_WORDS),
        "path_length": len(parts.path),
        "query_length": len(parts.query),
        "slash_count": url.count("/"),
        "special_char_count": sum(ch in "@?=&%_$!~*" for ch in url),
        "has_port": int(parts.port is not None),
        "has_punycode": int("xn--" in hostname),
        "double_slash_in_path": int("//" in parts.path),
        "digit_ratio": digit_count / max(1, len(url)),
    }
    segments = [segment for segment in parts.path.split("/") if segment]
    labels = hostname.split(".")
    suffix = labels[-1]
    host_length = max(1, len(hostname))
    frequencies = Counter(hostname)
    tail = parts.path.lower() + "?" + parts.query.lower()
    values.update({
        "has_path": int(bool(parts.path)),
        "path_depth": len(segments),
        "path_max_segment_length": max(map(len, segments), default=0),
        "path_extension": int(bool(segments and re.search(r"\.[a-zA-Z0-9]{1,8}$", segments[-1]))),
        "path_digit_ratio": sum(ch.isdigit() for ch in parts.path) / max(1, len(parts.path)),
        "path_percent_count": parts.path.count("%"),
        "query_pair_count": parts.query.count("&") + bool(parts.query),
        "hostname_digit_ratio": sum(ch.isdigit() for ch in hostname) / host_length,
        "hostname_entropy": -sum((count / host_length) * math.log2(count / host_length)
                                 for count in frequencies.values()),
        "hostname_hyphens": hostname.count("-"),
        "hostname_max_label_length": max(map(len, labels)),
        "hostname_vowel_ratio": sum(ch in "aeiou" for ch in hostname) / host_length,
        "hostname_digit_runs": len(re.findall(r"\d+", hostname)),
        "suffix_length": len(suffix),
        "suffix_com": int(suffix == "com"),
        "suffix_org": int(suffix == "org"),
        "suffix_net": int(suffix == "net"),
        "suffix_other": int(suffix not in {"com", "org", "net"}),
        "uses_userinfo": int(parts.username is not None),
        "has_fragment": int(bool(parts.fragment)),
        "longest_hex_run": max(map(len, re.findall(r"[a-f0-9]{4,}", tail)), default=0),
        "path_has_nested_url": int("://" in tail or "%3a%2f%2f" in tail),
    })
    path_words = set(words_in(unquote(parts.path)))
    query_pairs = parse_qsl(parts.query, keep_blank_values=True)
    query_keys = {word for key, _ in query_pairs for word in words_in(key)}
    search_words = [word for key, value in query_pairs if key.lower() in SEARCH_FIELDS for word in words_in(value)]
    values.update({
        "hostname_account_word_count": len(ACCOUNT_TERMS.intersection(words_in(hostname))),
        "path_account_word_count": len(ACCOUNT_TERMS & path_words),
        "query_key_account_word_count": len(ACCOUNT_TERMS & query_keys),
        "search_text_account_word_count": len(ACCOUNT_TERMS.intersection(search_words)),
        "search_text_word_count": len(search_words),
        "help_or_search_path": int(bool(path_words & HELP_PATH_TERMS)),
        "decoded_query_has_link": int(any("://" in value or value.lstrip().startswith("//") for _, value in query_pairs)),
    })
    return {name: values[name] for name in FEATURE_NAMES}


def explain_url_signals(raw_url: str) -> list[str]:
    """Observable warning signs, NOT proof of danger or explanations of the model."""
    f = extract_features(raw_url)
    signals = []
    if f["ip_address"]:
        signals.append("Uses a numeric IP address instead of a domain name.")
    if f["at_count"]:
        signals.append("Contains @, which can hide the real destination.")
    if f["has_punycode"]:
        signals.append("Contains an encoded (xn--) internationalized domain label.")
    if f["subdomain_count"] >= 3:
        signals.append("Has multiple subdomain levels.")
    if f["hostname_account_word_count"] or f["path_account_word_count"] or f["query_key_account_word_count"]:
        signals.append("Has account or verification terms in the hostname, path, or parameter name.")
    elif f["suspicious_word_count"] and not f["search_text_account_word_count"]:
        signals.append("Includes account or verification-related words.")
    if f["url_length"] >= 100:
        signals.append("Has a long URL (100+ characters).")
    if f["double_slash_in_path"]:
        signals.append("Contains // within the URL path.")
    if not f["https"]:
        signals.append("Explicitly uses HTTP rather than HTTPS.")
    return signals
