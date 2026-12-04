"""Look for declared adult ratings and explicit age prompts in static HTML."""
from html.parser import HTMLParser
import re


ADULT_RATINGS = {"adult", "rta-5042-1996-1400-1577-rta"}
PROMPT_TAGS = {"title", "h1", "h2", "h3", "button"}
AGE_GATE = re.compile(
    r"(?:are you (?:at least )?18(?:\s*\+|(?: years old)?(?: or older)?)|"
    r"(?:yes, )?(?:i am|i'm) (?:at least )?18(?:\s*\+|(?: years old)?(?: or older)?)|"
    r"you must be (?:at least )?18(?: years old)?(?: or older)? to (?:enter|continue)|"
    r"18\s*\+\s*only)[.!?]?",
    re.IGNORECASE,
)
AGE_RATING_LABELS = {
    "adult_rating": "18+ signal found: the page declares an adult rating.",
    "age_gate": "Possible 18+ restriction: the page HTML contains an age prompt.",
    "unknown": "Unknown: no 18+ signals were found in the HTML checked.",
}


class AgeRatingParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.adult_rating = False
        self.age_gate = False
        self.prompt_tag = None
        self.prompt_text = []

    def handle_starttag(self, tag, attrs):
        if tag == "meta":
            attributes = dict(attrs)
            label = (attributes.get("name") or attributes.get("http-equiv") or "").strip().lower()
            value = (attributes.get("content") or "").strip().lower()
            self.adult_rating |= label == "rating" and value in ADULT_RATINGS
        if tag in PROMPT_TAGS and self.prompt_tag is None:
            self.prompt_tag = tag

    def handle_data(self, data):
        if self.prompt_tag is not None:
            self.prompt_text.append(data)

    def handle_endtag(self, tag):
        if tag == self.prompt_tag:
            text = " ".join("".join(self.prompt_text).split()).replace("’", "'")
            self.age_gate |= bool(AGE_GATE.fullmatch(text))
            self.prompt_tag = None
            self.prompt_text.clear()


def inspect_age_rating(html: str) -> str:
    parser = AgeRatingParser()
    parser.feed(html)
    parser.close()
    if parser.adult_rating:
        return "adult_rating"
    if parser.age_gate:
        return "age_gate"
    return "unknown"
