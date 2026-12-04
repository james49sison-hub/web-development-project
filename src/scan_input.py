"""Validate interactive scanner inputs before running the URL model."""
from functools import lru_cache
from ipaddress import ip_address
from pathlib import Path
import re
from urllib.parse import urlsplit

from src.inference import analyze_url
from src.url_features import normalize_url


@lru_cache(maxsize=1)
def public_domain_suffixes() -> frozenset[str]:
    # Source: https://data.iana.org/TLD/tlds-alpha-by-domain.txt
    snapshot = Path(__file__).with_name("iana_tlds.txt")
    return frozenset(
        line.lower() for line in snapshot.read_text(encoding="ascii").splitlines()
        if line and not line.startswith("#")
    )


def validate_scan_address(address: str) -> tuple[str, bool]:
    address = address.strip()
    if not address:
        raise ValueError("Enter a website address, such as https://example.com.")
    if any(character in address for character in ('\\', '<', '>', '"')):
        raise ValueError("Enter a web address without file paths or surrounding markup.")
    if re.search(r"%(?![0-9a-fA-F]{2})", address):
        raise ValueError("The address contains an invalid percent escape.")

    has_scheme = bool(re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", address))
    if not has_scheme:
        authority = re.split(r"[/?#]", address, maxsplit=1)[0]
        if "@" in authority:
            raise ValueError("Enter a website address instead of an email address.")
    normalized = normalize_url(address if has_scheme else f"https://{address}")
    parts = urlsplit(normalized)
    host_port = parts.netloc.rsplit("@", 1)[-1]
    if host_port.endswith(":") or ("[" in host_port and not re.fullmatch(r"\[[^\]]+\](?::[0-9]+)?", host_port)):
        raise ValueError("The address has an invalid hostname or port.")

    hostname = parts.hostname or ""
    try:
        ip_address(hostname)
    except ValueError:
        try:
            domain = hostname.encode("idna").decode("ascii")
        except UnicodeError as error:
            raise ValueError("The address has an invalid domain name.") from error
        labels = domain.split(".")
        if len(domain) > 253 or labels[-1].isdigit() or any(
            not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
            for label in labels
        ):
            raise ValueError("The address has an invalid domain name.")
        if not has_scheme and labels[-1].lower() not in public_domain_suffixes():
            raise ValueError("Enter a full website address starting with http:// or https://.")

    return normalized, not has_scheme


def analyze_scan_address(model, address: str) -> dict:
    normalized, assumed_protocol = validate_scan_address(address)
    result = analyze_url(model, normalized)
    result["input_url"] = address.strip()
    result["protocol_assumed"] = assumed_protocol
    return result
