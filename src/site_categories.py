"""Find clues about site content in addresses and self-reported page metadata."""

import re
from urllib.parse import unquote, urlsplit


URL_HINTS = {
    "gambling": re.compile(r"\b(?:casino|gambling|sportsbook|sports betting|bet[0-9]+|[0-9]+bet)\b"),
    "adult": re.compile(r"\b(?:porn|pornography|xxx|nsfw|adult content|adult videos)\b"),
}
COMPOUND_CASINO_HOST = re.compile(r"\b(?:casino[a-z0-9]+|[a-z0-9]+casino)\b")
PAGE_HINTS = {
    "gambling": re.compile(
        r"\b(?:online casino|online gambling|sportsbook|sports betting|bet on sports|"
        r"real money gambling|real money slots|place your bets)\b"
    ),
    "adult": re.compile(
        r"\b(?:pornography|porn videos|adult videos|xxx videos|nsfw content|"
        r"sexually explicit content|explicit adult content)\b"
    ),
    "scam": re.compile(
        r"\b(?:guaranteed (?:investment|crypto|daily) returns|"
        r"pay (?:a |the )?(?:processing |upfront )?fee to claim (?:your |a )?(?:prize|winnings))\b"
    ),
}


def url_category_signals(url: str) -> set[str]:
    parts = urlsplit(url)
    hostname = (parts.hostname or "").rstrip(".")
    host = re.sub(r"[-_.]+", " ", hostname).casefold()
    path = re.sub(r"[-_./]+", " ", unquote(parts.path)).casefold()
    signals = {
        category for category, pattern in URL_HINTS.items()
        if pattern.search(host) or pattern.search(path)
    }
    if hostname.endswith(".bet") or COMPOUND_CASINO_HOST.search(host):
        signals.add("gambling")
    if hostname.endswith((".adult", ".sex")):
        signals.add("adult")
    return signals


def metadata_category_signals(text: str) -> set[str]:
    normalized = " ".join(re.sub(r"[-_]+", " ", text.casefold()).split())
    return {category for category, pattern in PAGE_HINTS.items() if pattern.search(normalized)}
