# Combined corpus model results (legacy + Windows 11 hard pilot)

This document records the model comparison requested for the final Uncloak release.
It combines the legacy 2,636-row corpus with the 618-row Windows 11 hard pilot and
selects one runtime model from measured grouped out-of-fold results.

## Corpus

| measure | value |
|---|---|
| legacy rows | 2,636 (53 source groups, CTU-MCFP plus earlier lab captures) |
| Windows 11 hard-pilot rows | 618 (5 sessions, B2-S1, B3, C1, C2, S1) |
| combined rows | 3,254 (`data/samples/uncloak_combined_dataset_v1.csv`) |
| benign / C2 | 1,065 benign (32.73%) / 2,189 C2 (67.27%) |
| groups | 58 (legacy `source_id` and pilot `session_id` unified) |
| validation | 5-fold StratifiedGroupKFold by session/source group |
| host-context features | `proc_signed` and `proc_path_class` masked to zero during training and inference |
| impossible IAT | 0 on the pilot; legacy defects remain documented in `RESUME_DATASET_ET_VALIDATION.md` |

The 5-fold split fix in `dataset/train/splits.py` is part of this work. The previous
greedy cost compared raw projected error and left folds 3 and 4 empty on imbalanced
groups. The corrected split evaluates the error delta and fills all 5 folds with both
classes and no group leakage.

## Model comparison

All candidates used identical folds, identical log1p transforms and identical
host-context masking. The table reports grouped out-of-fold ROC-AUC and PR-AUC on the
full combined corpus, the Windows 11 hard-pilot subset, and recall at a matched 5%
false-positive rate over all benign OOF windows.

| model | combined ROC-AUC | combined PR-AUC | hard-pilot ROC-AUC | hard-pilot PR-AUC | recall @ 5% all FPR | hard-pilot recall @ 5% all FPR |
|---|---:|---:|---:|---:|---:|---:|
| Logistic Regression (JSON) | 0.7223 | 0.8583 | 0.5530 | 0.3097 | 0.2243 | 0.0410 |
| Random Forest | 0.8173 | 0.9143 | 0.7637 | 0.5239 | 0.4477 | 0.2787 |
| HistGradientBoosting | 0.8465 | 0.9283 | 0.8898 | 0.8288 | 0.5925 | 0.7213 |
| **XGBoost** | **0.8492** | **0.9306** | **0.9015** | **0.8590** | **0.6016** | **0.7623** |

XGBoost is the best single model on combined ROC-AUC, combined PR-AUC, hard-pilot
ROC-AUC, hard-pilot PR-AUC and hard-pilot recall at the 5% false-positive point.
Equal-probability and rank-average fusions of XGBoost and HistGradientBoosting reached
0.8506 ROC-AUC at best, a negligible gain over 0.8492 while doubling the model
artefacts and inference paths, so the final runtime ships one XGBoost model.

## Operating thresholds and artifacts

- Runtime artifact: `src/uncloak/detection/c2_model_v2.json` (also copied to
  `data/samples/c2_model_v2.json`), 400 boosted trees, depth 3, 12 features after
  transforms, 196 KB safe JSON, no pickle, no joblib, no native runtime.
- Out-of-fold benign-score thresholds: HIGH/alert `0.970872` (5% benign alert rate),
  CRITICAL `0.983066` (about 2.8% benign alert rate), evaluating `0.75`.
- Default agent policy thresholds: alert `0.970`, block `0.980`.
- At the HIGH threshold, combined OOF recall is `0.6048` and hard-pilot C2 recall is
  `0.7623`. At the CRITICAL threshold, combined OOF recall is `0.5299` and hard-pilot
  C2 recall is `0.6803`.
- Full metrics: `dataset/models/metrics_combined_v1.json`. Out-of-fold predictions:
  `dataset/work/oof_combined_v1.csv`. Export script:
  `dataset/train/export_xgboost_runtime.py`.

## Honest limits

The combined metrics are within-corpus grouped estimates, not a claim of general
production generalization. The legacy corpus contains known capture defects and the
Windows 11 hard pilot covers one host, five sessions, three attack families and two
frameworks. The full acceptance-gate corpus (six or more hosts, twelve host-days, four
frameworks and eight families) is still not available. This model is the best measured
model on the data Uncloak actually has, and the runtime metadata states the corpus
sizes and limitations explicitly.
