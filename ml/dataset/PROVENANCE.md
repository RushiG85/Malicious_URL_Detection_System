# Dataset Provenance

The ML pipeline under `ml/` combines legitimate and malicious URL corpora stored in `ml/dataset/`:

| Artifact | Purpose | Source / Composition |
|---|---|---|
| `PhiUSIIL_Phishing_URL_Dataset.csv` | Base phishing & legitimate URL corpus | PhiUSIIL Phishing URL Dataset |
| `real_world/benign/tranco.csv` | High-reputation benign domains | Tranco top domain list |
| `real_world/malicious/openphish.txt` | Active phishing URLs | OpenPhish community feed |
| `prepared/combined_urls.csv` & `combined_urls_v3.csv` | Merged & deduplicated URL corpora | Combined PhiUSIIL + Tranco + OpenPhish + hard negatives/positives |
| `prepared/training_urls_v3.csv` | Domain-aware training split input | Used by `ml/training/train_model_v7_4.py` and `ml/training/benchmark_models.py` |

## Leakage Prevention

- Splits in `train_model_v7_4.py` and `benchmark_models.py` use `StratifiedGroupKFold` grouped by registered domain so URLs sharing the same domain do not span train and validation/test folds.
- `ml/saved_models/evaluation_report.json` records exact validation metrics across Logistic Regression, Decision Tree, HistGradientBoosting, and Random Forest on the 41 V6 security features.
