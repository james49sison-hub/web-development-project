"""Offline website profiles sourced from official organization and product pages."""

# Each entry contains the site or service name, a short description, and its source.
WEBSITE_PROFILES = {
    "google.com": ("Google", "Google’s products include Search, Maps, and Google Workspace.", "https://about.google/"),
    "chatgpt.com": (
        "ChatGPT by OpenAI", "OpenAI’s chat assistant for tasks such as writing and learning.",
        "https://chatgpt.com/overview/",
    ),
    "msn.com": (
        "MSN by Microsoft", "Microsoft’s news, weather, and entertainment service.",
        "https://explore.microsoft.com/en-us/msn",
    ),
    "reddit.com": ("Reddit", "A platform for communities, discussions, and user posts.", "https://redditinc.com/"),
    "wikipedia.org": ("Wikipedia", "A free online encyclopedia and a Wikimedia project.", "https://www.wikimedia.org/"),
    "booking.com": (
        "Booking.com", "A travel booking platform for accommodations and other travel services.",
        "https://www.booking.com/content/about.en-gb.html",
    ),
    "csucc.edu.ph": (
        "Caraga State University Cabadbaran Campus", "The campus website for university news and student services.",
        "https://csucc.edu.ph/",
    ),
    "nasa.gov": (
        "NASA", "The U.S. space agency publishes mission information and science resources.",
        "https://www.nasa.gov/about/",
    ),
    "noaa.gov": (
        "NOAA", "A U.S. agency providing weather, ocean, and climate information.",
        "https://www.noaa.gov/about-our-agency",
    ),
    "python.org": ("Python", "The official site for Python information and documentation.", "https://www.python.org/about/"),
    **dict.fromkeys(
        ("example.com", "example.org", "example.net"),
        ("IANA example domain", "Reserved for documentation and examples.", "https://www.iana.org/help/example-domains"),
    ),
}

SERVICE_PROFILES = {
    "support.google.com": ("Google Help Center", "Google’s help and troubleshooting articles.", "https://support.google.com/"),
    "books.google.com": (
        "Google Books", "Google’s search and preview service for books.",
        "https://support.google.com/websearch/answer/43729",
    ),
    "translate.google.com": ("Google Translate", "Google’s translation service.", "https://support.google.com/translate/"),
    "script.google.com": (
        "Google Apps Script", "Google hosts web apps here. Each deployment has its own publisher.",
        "https://developers.google.com/apps-script/guides/web",
    ),
    "developer.mozilla.org": (
        "MDN Web Docs", "Mozilla’s documentation and tutorials for web development.",
        "https://developer.mozilla.org/en-US/about",
    ),
}

PAGE_PROFILES = {
    ("support.google.com", "/accounts"): (
        "Google Account Help", "Help with Google Account settings, security, and account recovery.",
        "https://support.google.com/accounts/?hl=en",
    ),
    ("support.google.com", "/mail"): (
        "Gmail Help", "Help with sending email, organizing your inbox, and changing Gmail settings.",
        "https://support.google.com/mail/?hl=en",
    ),
}
