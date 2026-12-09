REAL ORIGINAL DATASET INCLUDED:
PhiUSIIL_Phishing_URL_Dataset.csv
Source: UCI PhiUSIIL Phishing URL Dataset (ID 967)
https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset

235,795 original rows; 235,370 distinct original URL strings.
Model extraction yields 235,362 distinct valid normalized URL records.
0 = phishing (100,945 original), 1 = legitimate (134,850 original).

The CSV has 56 columns; the working app uses the URL and label fields
and derives its own URL-text features to classify newly entered URLs.

OPTIONAL LEGITIMATE URL SUPPLEMENT:
LEGITIMATE_URLS.csv contains public HTTPS pages selected from the same-site
sitemaps recorded in the source_sitemap column. Sampling includes short and
long paths and caps the number of examples per hostname. The trainer uses
these published pages as legitimate examples and derives labeled synthetic
query variants from them. The variants are counted separately in evaluation.
Each supplemental hostname stays in one partition. Hostnames already in
PhiUSIIL retain their original partition. The two example.com demo addresses
are not included in the supplement.

LEGITIMATE_QUERY_URLS.csv adds same-host public navigation links. It contains
publicly linked search and navigation URLs and a small set of long public
search requests and homepage aliases verified to respond with HTML. The source
page or search endpoint for each example is recorded in source_page.

When the navigation supplement is present, the trainer also makes controlled
query variants from labeled PhiUSIIL homepages and verified homepage aliases. These exercise search,
language, and tracking parameter layouts. These generated examples are
measured separately from public sitemap and navigation URLs. The Booking.com
and Google Translate examples provided for review are not explicit training rows.

LEGITIMATE_HELP_URLS.csv contains public help documentation and same-host
links published by official support sites. The source document for each URL
is recorded in source_page. Help pages and their synthetic search variants
stay in the same hostname split and are evaluated as separate groups. The
Google Account Help search URL provided for review is excluded from training.

LEGITIMATE_REGIONAL_AND_NAVIGATION_URLS.csv records additional public URLs as
regional pages, homepage aliases, help pages, search links, or tracking links.
Regional pages, aliases, and search requests were checked for an HTTPS HTML
response on the same site. Help links also include links published on official
support pages. Tracking examples use publicly documented links. The source
page or endpoint is recorded in source_page. New examples follow existing
hostname assignments where available and are counted by category in the report.
The exact MSN link provided for review is excluded from this file.
