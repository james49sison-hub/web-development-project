# PhishGuard model evaluation

The original PhiUSIIL dataset contains 235,795 rows. After validation and
deduplication, 235,362 remained. The original legitimate URLs are homepages.
To train on a wider range of legitimate paths, the supplement adds 4,706
public sitemap URLs from 26 hostnames and 4,706 synthetic query variants.
The sitemap source for each sampled URL is recorded in data/LEGITIMATE_URLS.csv.

## Method

The trainer keeps the original PhiUSIIL partitions and assigns each
supplemental hostname to one partition. A site and its leading-www variant
stay together. The synthetic URLs stay in the same partition as their source
pages. Other subdomains may occur across splits.

The same original-data Gradient Boosting model is retrained as a baseline.
Model selection uses validation macro F1 among candidates that reduced
long-URL false flags on the available validation cohorts and stayed within
one percentage point of the baseline phishing recall. The selected Gradient
Boosting candidate gives additional weight to long supplemental examples.

## Held-out results

| Measure | Original-data baseline | Selected model |
| --- | ---: | ---: |
| Accuracy on the original 46,948 PhiUSIIL URLs | 98.41% | 98.31% |
| Accuracy on all 48,416 held-out URLs | 95.42% | 96.86% |
| Phishing recall | 97.12% | 96.85% |
| Long legitimate sitemap URLs incorrectly flagged | 320 / 320 | 157 / 320 |
| Long synthetic query variants incorrectly flagged | 692 / 692 | 289 / 692 |
| Long phishing URLs correctly flagged | 1,234 / 1,234 | 1,219 / 1,234 |

The long-URL cohorts use 100 or more characters as measured by the URL
feature extractor. The combined benchmark includes synthetic URLs. These
variants model ordinary query parameters and do not measure live search or
sign-in pages. The published links cover a limited set of sites. The risk
score is a screening indicator. The complete audit, model comparison,
and confusion matrices are in training_report.json and model_comparison.csv.
