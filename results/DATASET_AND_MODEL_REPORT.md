# PhishGuard model evaluation

PhiUSIIL contains 235,795 original rows. After validation and deduplication,
235,362 remained. Its legitimate examples are homepages. The supplements
contain 4,706 public sitemap links, 106 public navigation examples, and
374 public help links from 18 hostnames. The trainer also generates
controlled search and tracking query variants. The CSV files record sources.

## Method

The 49 URL features measure the hostname, path, query keys, and search text
separately. Previously established hostname partitions were preserved. A
public help page and its synthetic variants stay in the same partition.
The previously deployed classifier was evaluated on its original 42 inputs.

The selected Gradient Boosting candidate weights legitimate help and
navigation examples as well as long phishing URLs. It had the highest
validation macro F1 among eligible models. Eligibility checked false flags
on legitimate long URLs and held-out help URLs, as well as phishing recall
overall and on long URLs. Selection occurred before testing.

## Held-out results

| Measure | Previously deployed | Selected model |
| --- | ---: | ---: |
| Accuracy on the original 46,948 PhiUSIIL URLs | 98.37% | 98.37% |
| Accuracy on all 49,127 held-out URLs | 97.26% | 97.39% |
| Phishing recall | 96.98% | 96.99% |
| Long phishing URLs correctly flagged | 1,229 / 1,234 | 1,234 / 1,234 |
| Public help URLs incorrectly flagged | 5 / 7 | 3 / 7 |
| Synthetic help queries incorrectly flagged | 4 / 14 | 0 / 14 |
| Long legitimate sitemap URLs incorrectly flagged | 151 / 320 | 151 / 320 |
| Long synthetic sitemap queries incorrectly flagged | 172 / 692 | 182 / 692 |

The public help test group is small, and synthetic query variants measure
controlled layouts. The combined benchmark includes both public and
synthetic examples. It measures the classifier alone. The scanner also
applies webpage inspection rules and narrow recognition for some public
routes. The complete audit and comparisons are in training_report.json and
model_comparison.csv.
