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

## Regional and public navigation training trial

The new supplement contains 284 URLs from 59 hostnames, including 71
regional pages, 6 homepage aliases, 171 help pages, 33 searches, and 3
tracking links. In this trial, 241 examples went to training, 23 to
validation, and 20 to testing. Established hostname assignments were kept.
The full MSN link used for manual verification was excluded from training.

| Measure on the same 49,147 test URLs | Live model | Validation-selected trial model | Verified-navigation candidate |
| --- | ---: | ---: | ---: |
| Accuracy | 97.36% | 96.71% | 97.42% |
| Phishing recall | 96.99% | 95.72% | 96.98% |
| Long phishing URLs correctly flagged | 1,234 / 1,234 | 1,000 / 1,234 | 1,234 / 1,234 |
| Verified regional pages incorrectly flagged | 13 / 13 | 10 / 13 | 10 / 13 |
| Verified homepage aliases incorrectly flagged | 1 / 2 | 2 / 2 | 1 / 2 |
| Verified help pages incorrectly flagged | 0 / 4 | 0 / 4 | 0 / 4 |
| Verified tracking links incorrectly flagged | 1 / 1 | 1 / 1 | 1 / 1 |

The validation-selected trial model scored the bare MSN regional URL at
1.6% and the full tracking URL at 78.8%. The live model scored both at
99.8%. The trial was kept out of production because the validation-selected
model missed substantially more long phishing links on the test set. The
20 held-out supplemental examples cover only a few links per category.
There were no new verified search links in the held-out test split.
