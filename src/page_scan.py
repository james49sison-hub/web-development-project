"""Inspect public HTML using bounded requests and a non-executing parser."""
from __future__ import annotations

from html.parser import HTMLParser
from http.client import HTTPConnection, HTTPSConnection, HTTPException
from ipaddress import ip_address
import socket
from time import monotonic
from urllib.parse import quote, urldefrag, urljoin, urlsplit

from src.age_rating import inspect_age_rating
from src.site_categories import metadata_category_signals
from src.url_features import normalize_url

MAX_BYTES = 2 * 1024 * 1024
REDIRECTS = {301, 302, 303, 307, 308}
CATEGORY_META_FIELDS = {"description", "og:title", "og:description", "twitter:title", "twitter:description"}


def inspection_limit_notice(page_check: dict) -> str:
    limit = page_check.get("html_limit_bytes", 512 * 1024)
    if limit >= 1024 * 1024:
        size = f"{limit / (1024 * 1024):g} MB"
    else:
        size = f"{limit / 1024:g} KB"
    return f"Only the first {size} of HTML were checked."


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.form = None
        self.forms = []
        self.has_password = False
        self.base = None
        self.category_signals = set()
        self.title_parts = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "title":
            self.title_parts = []
        if tag == "meta":
            field = (attrs.get("name") or attrs.get("property") or "").strip().lower()
            if field in CATEGORY_META_FIELDS:
                self.category_signals.update(metadata_category_signals(attrs.get("content") or ""))
        if tag == "base" and self.base is None and attrs.get("href"):
            self.base = attrs["href"]
        if tag == "form":
            self.form = {"action": attrs.get("action") or "", "password": False}
            self.forms.append(self.form)
        if tag == "input" and (attrs.get("type") or "").lower() == "password":
            self.has_password = True
            if self.form is not None:
                self.form["password"] = True
        if tag in {"input", "button"} and self.form is not None and attrs.get("formaction"):
            self.form.setdefault("overrides", []).append(attrs["formaction"])

    def handle_endtag(self, tag):
        if tag == "title" and self.title_parts is not None:
            self.category_signals.update(metadata_category_signals("".join(self.title_parts)))
            self.title_parts = None
        if tag == "form":
            self.form = None

    def handle_data(self, data):
        if self.title_parts is not None:
            self.title_parts.append(data)


def _inspect_page_html(html, url):
    page = PageParser()
    page.feed(html)
    page.close()
    findings = []
    if page.has_password:
        findings.append("The page contains a password field.")
    checks = set()
    for form in page.forms:
        if not form["password"]:
            continue
        for action in [form["action"], *form.get("overrides", [])]:
            try:
                target = urlsplit(urljoin(urljoin(url, page.base or ""), action) if action else url)
            except ValueError:
                continue
            if target.scheme == "http":
                checks.add("A password form can submit over unencrypted HTTP.")
            if target.hostname and target.hostname.lower() != urlsplit(url).hostname:
                checks.add("A password form can submit to a different hostname.")
    if page.has_password and urlsplit(url).scheme == "http":
        checks.add("The page loads a password field over unencrypted HTTP.")
    return sorted(checks) + findings, bool(checks), sorted(page.category_signals)


def inspect_html(html, url):
    findings, warning, _ = _inspect_page_html(html, url)
    return findings, warning


def request_page(url, deadline):
    parts = urlsplit(normalize_url(url))
    if parts.username is not None or parts.password is not None:
        raise ValueError("Page requests with embedded credentials are blocked.")
    host = parts.hostname.encode("idna").decode("ascii")
    default_port = 443 if parts.scheme == "https" else 80
    port = parts.port if parts.port is not None else default_port
    if port != default_port:
        raise ValueError("Page requests are limited to standard web ports.")
    addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips = [ip_address(entry[4][0]) for entry in addresses]
    if not ips or any(
        not addr.is_global or addr.is_multicast or addr.is_reserved
        or (addr.version == 6 and (addr.ipv4_mapped or addr.sixtofour or addr.teredo))
        for addr in ips
    ):
        raise ValueError("The address does not resolve exclusively to public internet IPs.")
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError
    connection_type = HTTPSConnection if parts.scheme == "https" else HTTPConnection
    connection = connection_type(host, port, timeout=min(remaining, 4))
    # Connect to an already validated IP. Keep the URL hostname for Host and TLS verification.
    pinned_ip = str(next((addr for addr in ips if addr.version == 4), ips[0]))
    connection._create_connection = lambda address, timeout, source: socket.create_connection(
        (pinned_ip, port), timeout, source
    )
    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
    if parts.query:
        path += "?" + quote(parts.query, safe="/?%:@!$&'()*+,;=-._~")
    try:
        connection.request("GET", path, headers={
            "User-Agent": "PhishGuard/3.2", "Accept": "text/html,application/xhtml+xml",
            "Accept-Encoding": "identity", "Connection": "close",
        })
        with connection.getresponse() as response:
            if response.status in REDIRECTS:
                location = response.getheader("Location")
                if not location:
                    raise ValueError("The redirect has no destination.")
                return urljoin(url, location), None, False, response.status
            if not 200 <= response.status < 300:
                raise ValueError(f"The site returned HTTP {response.status}.")
            if response.headers.get_content_type() not in {"text/html", "application/xhtml+xml"}:
                raise ValueError("The response is not an HTML page.")
            if response.getheader("Content-Encoding", "identity").lower() != "identity":
                raise ValueError("The site returned an unsupported content encoding.")
            data = bytearray()
            while len(data) <= MAX_BYTES:
                if monotonic() >= deadline:
                    raise TimeoutError
                chunk = response.read1(min(16384, MAX_BYTES + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            truncated = len(data) > MAX_BYTES
            encoding = response.headers.get_content_charset() or "utf-8"
            try:
                html = data[:MAX_BYTES].decode(encoding, errors="replace")
            except (LookupError, UnicodeError):
                html = data[:MAX_BYTES].decode("utf-8", errors="replace")
            return url, html, truncated, response.status
    finally:
        connection.close()


def scan_page(url):
    deadline = monotonic() + 9
    redirects = []
    visited = set()
    try:
        for _ in range(4):
            url = urldefrag(url).url
            if url in visited:
                raise ValueError("The server returned a redirect loop.")
            visited.add(url)
            if monotonic() >= deadline:
                raise TimeoutError
            destination, html, truncated, http_status = request_page(url, deadline)
            if html is not None:
                findings, warning, content_categories = _inspect_page_html(html, url)
                status = "Credential form warning" if warning else "No high-risk credential signals found"
                return {"status": status, "findings": findings, "warning": warning,
                        "hostname": urlsplit(url).hostname, "truncated": truncated, "redirects": redirects,
                        "age_rating": inspect_age_rating(html), "html_limit_bytes": MAX_BYTES,
                        "content_categories": content_categories}

            source = urlsplit(url)
            hop = {
                "status": http_status,
                "source": f"{source.scheme}://{source.netloc.rsplit('@', 1)[-1]}",
                "destination": "Invalid or unsupported address",
                "hostname_changed": False,
                "https_downgraded": False,
            }
            redirects.append(hop)
            url = normalize_url(destination)
            target = urlsplit(url)
            hop.update(
                destination=f"{target.scheme}://{target.netloc.rsplit('@', 1)[-1]}",
                hostname_changed=source.hostname != target.hostname,
                https_downgraded=source.scheme == "https" and target.scheme == "http",
            )
        raise ValueError("Too many redirects.")
    except ValueError as error:
        reason = str(error)
    except TimeoutError:
        reason = "The page request timed out."
    except (OSError, HTTPException):
        reason = "The page could not be reached or its connection could not be verified."
    return {"status": "Page not checked", "reason": reason, "redirects": redirects}
