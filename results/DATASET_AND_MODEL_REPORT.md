# PhishGuard 3.1 model evaluation

The supplied PhiUSIIL CSV contains 235,795 records. After URL validation,
duplicate removal and exclusion of conflicting labels, 235,362 distinct
records remained. Label 0 means phishing and label 1 means legitimate.
The classifier uses URL text and derives its own features from that text.

## Method

The original Logistic Regression and Random Forest models use the original
20 URL features. The expanded Gradient Boosting candidate uses 42 features,
including hostname character patterns, path structure, query structure and
embedded URLs. Two other Gradient Boosting candidates use regularization
with the expanded features or hostname features alone. Every candidate used
the same 151,123 training URLs.
A separate validation split of 37,291 URLs selected the model by macro F1.
The final 46,948 test URLs were excluded from training and selection.
Splits group hostnames after removing a leading www, so www and apex
variants stay together. Other subdomains may occur across splits.

## Held-out results

| Model | Accuracy | Macro F1 | Phishing recall | Missed phishing | False alarms |
| --- | ---: | ---: | ---: | ---: | ---: |
| Logistic Regression, original features | 96.59% | 96.50% | 94.59% | 1,083 | 517 |
| Random Forest, original features | 97.24% | 97.17% | 95.29% | 943 | 352 |
| Gradient Boosting, expanded features | 98.39% | 98.35% | 97.04% | 593 | 165 |
| Gradient Boosting, regularized | 98.41% | 98.37% | 97.12% | 576 | 172 |
| Gradient Boosting, hostname features | 82.47% | 81.07% | 64.86% | 7,036 | 1,194 |

The regularized model had the highest validation macro F1. It caught 19,444
of 20,020 phishing URLs in the test set, 17 more than expanded Gradient
Boosting, and flagged seven additional legitimate URLs. The complete audit
and per-class metrics are in results/training_report.json.

All 134,850 legitimate records in the source begin with https://www. and
use the root path. The dataset therefore cannot measure false alarms on
legitimate sign-in and signed-in pages. The trainer evaluates an account-weighted
candidate only when labeled legitimate account paths are present in training.
Feature extraction ignores the leading www to reduce this formatting bias.
The legitimate class still has limited URL variety. These results describe
the supplied dataset, and performance on current websites has yet to be
measured. The scan runs offline and the score is an uncalibrated model output.

On these same test groups, the previous model scored 99.52% accuracy while
treating an empty root path and a single slash as different patterns.
The updated feature extractor treats them alike for training and prediction.
Both expanded Gradient Boosting candidates use that updated extractor. For example,
https://www.facebook.com/ and https://www.facebook.com now receive the same
score. A slash after a non-root path remains part of the URL features.
