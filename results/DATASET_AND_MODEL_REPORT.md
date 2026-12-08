# PhishGuard model evaluation

PhiUSIIL contains 235,795 original rows. After validation and deduplication,
235,362 remained. Its legitimate examples are homepages. A supplement adds
4,706 public sitemap links and 106 public navigation examples, including
verified search URLs and homepage aliases. The trainer also generates
controlled query variants from legitimate homepages, sitemap URLs, and
verified homepage aliases. The CSV files identify the sources.

## Method

The original PhiUSIIL partitions and previous supplemental host assignments
were preserved. Supplemental URLs and variants of the same hostname use a
single partition. The original classifier and the previous deployed
classifier were compared on the same examples as the candidates.

The selected Gradient Boosting candidate weights both ordinary navigation
examples and long phishing URLs. Its validation macro F1 was highest among
candidates that reduced long-URL false flags and kept validation phishing
recall within one percentage point of the previously deployed model for both
overall phishing URLs and long phishing URLs.

## Held-out results

| Measure | Previously deployed | Selected model |
| --- | ---: | ---: |
| Accuracy on the original 46,948 PhiUSIIL URLs | 98.31% | 98.37% |
| Accuracy on all 49,106 held-out URLs | 95.78% | 97.28% |
| Phishing recall | 96.85% | 96.98% |
| Long legitimate sitemap URLs incorrectly flagged | 157 / 320 | 151 / 320 |
| Long public navigation URLs incorrectly flagged | 2 / 2 | 0 / 2 |
| Long synthetic sitemap query variants incorrectly flagged | 289 / 692 | 172 / 692 |
| Long synthetic homepage queries incorrectly flagged | 505 / 605 | 0 / 605 |
| Long synthetic homepage alias queries incorrectly flagged | 11 / 31 | 0 / 31 |
| Long phishing URLs correctly flagged | 1,219 / 1,234 | 1,229 / 1,234 |

Long-URL cohorts use the 100-character threshold in the URL feature
extractor. The held-out public navigation sample is small. The synthetic
query benchmarks measure controlled layouts. The combined benchmark
includes both public and synthetic examples. It measures the classifier
alone. The scanner also applies documented route and inspection rules.
Scores are screening indicators. The complete audit and model comparisons
are in training_report.json and model_comparison.csv.
