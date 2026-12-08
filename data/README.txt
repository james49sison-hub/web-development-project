REAL ORIGINAL DATASET INCLUDED:
PhiUSIIL_Phishing_URL_Dataset.csv
Source: UCI PhiUSIIL Phishing URL Dataset (ID 967)
https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset

235,795 original rows; 235,370 distinct original URL strings.
Model extraction yields 235,362 distinct valid normalized URL records.
0 = phishing (100,945 original), 1 = legitimate (134,850 original).

The CSV has 56 columns; the working app uses the URL and label fields
and derives its own 42 URL-text features to classify newly entered URLs.

OPTIONAL LEGITIMATE URL SUPPLEMENT:
LEGITIMATE_URLS.csv contains public HTTPS pages selected from the same-site
sitemaps recorded in the source_sitemap column. Sampling includes short and
long paths and caps the number of examples per hostname. The trainer uses
these published pages as legitimate examples and derives labeled synthetic
query variants from them. The variants are counted separately in evaluation.
Each supplemental hostname stays in one partition. Hostnames already in
PhiUSIIL retain their original partition. The two example.com demo addresses
are not included in the supplement.
