# Uncloak pilot dataset and model results

Generated from the pipeline artefacts. Every figure here is measured; the generator reads only files written by the extractor, the gates and the trainer.

## Dataset

| measure | value |
|---|---|
| benign rows | 496 |
| C2 rows | 122 |
| benign EIW | 172.0 |
| C2 EIW | 45.33 |
| benign host-days | 0.038 |
| sessions | 5 |
| attack families | anti_mad, rigid, uniform |
| frameworks | custom, sliver |
| impossible IAT windows | 0 |
| benign share | 0.8026 |

## Acceptance gates (`pilot` profile)

| gate | result | detail |
|---|---|---|
| benign rows | FAIL | 496 < required 1000 |
| c2 rows | PASS | 122 |
| benign EIW | FAIL | 172.0 < required 200 |
| c2 EIW | PASS | 45.33 |
| benign host-days | PASS | 0.038 |
| benign hosts | PASS | 1 |
| c2 hosts | PASS | 1 |
| sessions | PASS | 5 |
| attack families | PASS | 3 |
| distinct frameworks | PASS | 2 |
| impossible IAT windows | PASS | 0 |
| benign share | PASS | 0.8026 |

**2 gate(s) failed:** benign rows, benign EIW. The model trained here is a pilot artefact and is marked as ungated in its JSON.

## Detector on held-out sessions

| model | ROC-AUC | PR-AUC | recall at 1 FP/host-day | threshold |
|---|---|---|---|---|
| logistic_regression | 0.945 | 0.7765 | not resolvable | n/a |
| random_forest | 0.6651 | 0.2656 | 0.0 | 0.86 |

One false-positive channel is 26 false positives per host-day on 0.038 benign host-days, so a budget of one per host-day can only be met by a detector that emits no false positive at all across the entire benign corpus. Where a threshold is reported it is therefore the strictest possible reading of the budget, and where none is reported the budget is simply beyond resolution. This is a property of the corpus size, not of the detector: the budget becomes representative at roughly 26 hours of benign traffic. Until then the false-positive-rate table below is the operating point that means something.

Evaluation prevalence: 0.1974. Grouped folds by session, so no session contributes to both training and test.

## Shipped and legacy detectors on the same hard rows

Rows: 618 (496 benign, 122 C2), prevalence 0.1974, sessions 5, hosts B2.

| model | ROC-AUC | PR-AUC | recall at 1% FPR | recall at 5% FPR | benign mean score | C2 mean score |
|---|---|---|---|---|---|---|
| shipped_v1 | 0.6739 | 0.2845 | 0.0328 | 0.0328 | 0.3414 | 0.4767 |
| legacy_retrained | 0.6739 | 0.2845 | 0.0328 | 0.0328 | 0.3414 | 0.4767 |
| v2_hard_data | 0.945 | 0.7766 | 0.0738 | 0.7951 | 0.2898 | 0.9213 |

`shipped_v1` is the model in `data/samples`, trained before this corpus existed. `legacy_retrained` is the same model class retrained on the legacy 2 636-row corpus. `v2_hard_data` is scored out-of-fold on the new corpus. All three use Schema v1 features and identical host-context masking.

The first two rows are identical because they are the same model, and the artefact proves it: refitting the documented recipe on the legacy corpus reproduces the shipped coefficients exactly (largest absolute coefficient difference 0, intercept difference 0). That makes the comparison a single controlled contrast, the same detector on easy data versus hard data, rather than two baselines that happen to agree.

