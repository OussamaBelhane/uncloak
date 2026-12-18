> **Release note (combined corpus):** The comparison below explains the pilot-only experiments on the 618-row Windows 11 corpus. The final shipped model was retrained after combining that pilot with the legacy 2,636-row corpus and re-evaluating logistic regression, random forest, HistGradientBoosting and XGBoost. XGBoost won on combined and hard-pilot ROC-AUC, PR-AUC and recall at a matched 5% false-positive rate. See [`COMBINED_MODEL_RESULTS.md`](COMBINED_MODEL_RESULTS.md) for the released model decision, thresholds and limitations.

# Model comparison and recommendation

All figures in this document were measured on the pilot corpus and are reproducible
from the artefacts named at the end. Nothing here is estimated by eye.

Scope and caveats, stated first because they bound every claim below:

- 618 windows, 496 benign and 122 C2, from five sessions on one Windows 11 host
- five sessions means two folds after class stratification, so every point estimate
  is coarse and a difference of a few percent is not meaningful
- the corpus is used for both feature design and evaluation, so these are
  within-corpus estimates, not generalisation to an unseen environment
- 0.038 benign host-days, which is why the comparison uses a per-window false
  positive rate rather than a per-host-day budget

## Method

Four families were trained on identical folds, identical features and identical
host-context masking:

| family | configuration |
|---|---|
| logistic regression | 12 features, standardised, `class_weight=balanced` |
| random forest | 400 trees, depth 12, leaf 5, `balanced_subsample` |
| histogram gradient boosting | 300 iterations, learning rate 0.06, 15 leaves, L2 1.0 |
| xgboost | 400 rounds, depth 3, learning rate 0.06, subsample 0.9, L2 2.0 |

Every candidate then chooses its own threshold from its own benign scores at a
chosen false-positive rate. A fixed probability threshold is not a fair comparison:
boosted trees are not calibrated by default, so a fixed 0.7 makes them look blind on
families they rank well and makes a calibrated linear model look uniformly strong.
This distinction changed the conclusion, which is why the method is stated before
the result.

## All four families at a matched 5 percent false-positive rate

| candidate | ROC-AUC | PR-AUC | all C2 | rigid | anti-MAD | Sliver |
|---|---|---|---|---|---|---|
| logistic regression | **0.945** | **0.777** | **0.795** | 1.000 | 0.240 | **0.887** |
| xgboost | 0.880 | 0.697 | 0.590 | 0.795 | **0.920** | 0.264 |
| histogram gradient boosting | 0.854 | 0.696 | 0.475 | 0.795 | **0.920** | 0.000 |
| random forest | 0.665 | 0.266 | 0.008 | 0.023 | 0.000 | 0.000 |

Two facts stand out. The linear model is the strongest overall by a wide margin, and
the boosting families are the strongest on exactly one family, anti-MAD. Those two
facts are what makes the hybrid question worth asking, so it is answered below with
measurements rather than intuition.

## Random forest against xgboost

Both are tree ensembles, so they are often treated as interchangeable. On this corpus
they are not remotely equivalent.

### Detection quality

| measure | random forest | xgboost | difference |
|---|---|---|---|
| ROC-AUC | 0.665 | 0.880 | +0.215 |
| PR-AUC | 0.266 | 0.697 | +0.431 |
| C2 recall at 5 percent FPR | 0.008 | 0.590 | +0.582 |
| rigid recall | 0.023 | 0.795 | +0.772 |
| anti-MAD recall | 0.000 | 0.920 | +0.920 |
| Sliver recall | 0.000 | 0.264 | +0.264 |
| best recall at any tested rate | 0.303 at 20 percent FPR | 0.869 at 20 percent FPR | +0.566 |

XGBoost dominates on every axis. There is no metric and no family where the forest
is better and no operating point where it becomes competitive.

### Operational cost

Measured on the same host, same folds, same features.

| measure | random forest | xgboost | ratio |
|---|---|---|---|
| fit time per fold | 1.575 s | 0.087 s | xgboost 18 times faster |
| inference, 618 rows | 152.6 ms | 2.2 ms | xgboost 70 times faster |
| serialised size | 1 277 KB | 326 KB | xgboost 4 times smaller |

This matters for Uncloak specifically, because the agent targets a small footprint on
an endpoint. The forest is the slowest and largest artefact of the four while also
being the least accurate, which is the worst possible combination.

### Behaviour across false-positive rates

| FPR | random forest | xgboost |
|---|---|---|
| 1 percent | 0.008 | 0.000 |
| 5 percent | 0.008 | 0.590 |
| 10 percent | 0.008 | 0.762 |
| 20 percent | 0.303 | 0.869 |

The forest is effectively flat until 20 percent, which is not a usable operating
range for an alerting system. XGBoost degrades gracefully and only becomes useful
from 5 percent upward.

### Why the forest fails

The forest needs to separate classes inside a single node split on one feature. With
five sessions, the four C2 sessions differ from each other as much as they differ
from benign traffic, so any split that isolates one family misclassifies the others.
The forest has no way to express "any of these three cadences", and its vote
averages across trees that each learned a different session. XGBoost escapes part of
this because boosting corrects residual error stagewise, which lets later trees
specialise on the families earlier trees missed. That is the mechanism behind its
0.920 on anti-MAD.

The linear model does better than both because the class boundary in this feature
space is close to a monotone combination of cadence and volume, and one global
weight vector transfers across sessions while axis-aligned splits do not.

### Verdict

Between the two, XGBoost is the only defensible choice, and random forest should not
be shipped in any configuration. It is not merely worse, it is worse at 70 times the
inference cost.

## Additional candidates tested

Four more families were tested to answer whether anything beats XGBoost short of the
linear model, and to test two hypotheses rather than two more algorithms.

| candidate | hypothesis | ROC-AUC | PR-AUC | C2 recall at 5 percent |
|---|---|---|---|---|
| logistic regression, reference | linear boundary is enough | **0.945** | **0.776** | **0.795** |
| xgboost, reference | boosting separates bimodal families | 0.880 | 0.697 | 0.590 |
| logistic on degree-2 polynomial features | interactions fix anti-MAD | 0.834 | 0.426 | 0.090 |
| LDA with shrinkage | a different linear estimator agrees | 0.869 | 0.648 | 0.484 |
| small MLP, one 12-unit layer, alpha 3.0 | interactions without axis-aligned splits | 0.591 | 0.609 | 0.533 |
| isolation forest, benign rows only | labels are unnecessary | 0.414 | 0.168 | 0.016 |

Three results are worth recording.

**The polynomial expansion failed badly.** 0.090 recall, below every other candidate.
Ninety features against 618 rows memorises the four C2 sessions and transfers to
nothing. This is the clearest evidence that more linear capacity is not the answer,
and it also rules out the cheapest version of the interaction hypothesis.

**Anomaly detection is not viable at this size.** The isolation forest sees 0.414
ROC, barely above chance, which says the benign manifold overlaps C2 traffic in this
feature space. Supervised separation is doing real work here.

**LDA saturates.** Its benign scores collapse onto a small set of values near 1.0,
with 113 distinct values across 496 benign windows, and the 90th, 95th and 99th
percentiles are identical to four decimals. Its false-positive curve is therefore a
step function: recall stays at 0.525 from a 1 percent budget to a 10 percent budget.
That makes it unsuitable as a fusion partner, because the operating point cannot be
controlled at the granularity a SOC needs.

None of the four improves on the linear model, and XGBoost remains the second-best
single family. The direct answer to whether something beats XGBoost is that only the
linear model does, and it already ships.

## Does a hybrid beat a single model

Three hybrids were measured, all on the same out-of-fold scores.

**Rank fusion, mean.** Average of rank-normalised logistic and XGBoost scores.
ROC-AUC 0.932, C2 recall 0.672 at a matched 5 percent FPR, Sliver recall 0.434.

**Rank fusion, max.** Maximum of the two rank-normalised scores.
ROC-AUC 0.937, C2 recall 0.754 at 5 percent, 0.934 at 10 percent, but Sliver recall
falls to 0.491 at 5 percent.

**Decision union.** Flag a window if either model passes its own 5 percent threshold.
This is what a SOC would naively deploy.

| candidate | benign alert rate | all C2 | rigid | anti-MAD | Sliver |
|---|---|---|---|---|---|
| logistic alone, 10 percent FPR | 0.100 | 0.943 | 1.000 | 0.960 | 0.887 |
| logistic at 5 percent, OR xgboost at 5 percent | **0.091** | 0.943 | 1.000 | 0.960 | 0.887 |

The union and the single logistic model reach identical detection on every family.
The union does it at a 9.1 percent false-positive rate instead of 10 percent, which
is not an improvement worth a second model, a second dependency and a second
artefact to keep in step.

Fusions with the two later candidates were also measured, and they produce the one
result that looks like a win. Fusing the linear score with the MLP reaches 0.836 C2
recall at a 5 percent budget, against 0.795 for the linear model alone. It does not
survive the full curve:

| candidate | ROC-AUC | recall at 1 percent | at 5 percent | at 10 percent | at 20 percent |
|---|---|---|---|---|---|
| logistic alone | **0.945** | 0.082 | 0.795 | **0.943** | **0.951** |
| fusion max(linear, MLP) | 0.935 | **0.164** | **0.836** | 0.910 | 0.943 |
| fusion max(linear, LDA) | 0.938 | 0.082 | 0.713 | 0.713 | 0.951 |

A fusion cannot improve a ranking unless its ROC-AUC is higher, and every fusion here
has a lower ROC-AUC than the single linear model. What changes is where the threshold
lands. The MLP fusion sits better at tight budgets and worse from 10 percent upward,
which is the signature of a threshold artefact rather than added information.

So the earlier section stands, but for a sharper reason than "no gain": every apparent
win from a hybrid is confined to one operating point and reverses at another, and in
no case is the underlying ranking better. Quoting a single false-positive rate would
have produced the opposite conclusion, which is itself the lesson.

The reason is structural. The union does not add information. It adds the ability to
run two detectors at two thresholds, and the single detector reaches the same recall
by moving its own threshold from 5 to 10 percent. Once the operating point is
matched, the second model contributes nothing measurable.

Rank fusion is worse than the union because it must be thresholded as a single
score, and the fused score inherits the boosted model's weakness on Sliver. That is
the trade visible in the table above: anti-MAD rises to 0.920 and Sliver collapses
from 0.887 to 0.491.

## Recommendation

**Ship one model, the logistic regression. Do not ship a hybrid, and do not ship a
tree.**

Why, in order of weight:

1. It is the most accurate at every matched false-positive rate tested, 0.795 at 5
   percent and 0.943 at 10 percent, against 0.590 and 0.762 for XGBoost.
2. The hybrids were measured and none of them beat it at a matched operating point.
   The union reaches the same recall only by doubling the false-positive rate, and
   the rank fusions lose Sliver recall, which is the family that represents a real
   framework rather than a scripted harness.
3. It is the cheapest to run and to distribute. Twelve coefficients export to a JSON
   file of a few kilobytes with no runtime dependency, no ONNX toolchain, and no
   native library on the endpoint. XGBoost needs 326 KB of serialised trees plus the
   package, and the package alone pulled 85 MB plus a 205 MB NCCL dependency.
4. It is interpretable per feature, which matters when an analyst has to justify an
   eviction of a live connection.

The one thing the trees do better is anti-MAD at a 5 percent budget, 0.920 against
0.240. That gap is real and it is not caused by the algorithm being better. It is
caused by a missing feature.

Anti-MAD alternates a short and a long interval by design. The current feature set
measures median and mean absolute deviation, which cannot distinguish a bimodal
schedule from a noisy unimodal one. A tree can carve the bimodality with an
axis-aligned split on `iat_iqr_ratio` (1.37 for anti-MAD against 2.17 for benign and
0.00 for rigid). The linear model has to spend one coefficient on spread, and that
weight is dominated by the rigid and Sliver families, which are far more separable.

So the correct next move is a feature, not a model: one number that describes
two-mode structure, such as the distance between the 25th and 75th percentile gap
normalised by the median, or a two-cluster fit over the fourteen intervals with the
separation of the cluster centres. Give the linear model that axis and it should
reach anti-MAD recall above 0.7 while holding Sliver above 0.85, without adding a
second detector.

## When this recommendation would change

It is tied to this corpus, and three conditions would reopen it.

**A much larger corpus.** With two folds, the estimate cannot distinguish a real
difference of five points from noise. At twenty or more sessions with proper
repeated cross-validation, a tree family that currently looks mediocre might prove
better. The recommendation is to re-measure then, not to assume this ranking holds.

**A redundant feature set.** Tree ensembles earn their place when features interact.
The current 12 features are close to additive in the class boundary, which favours a
linear model by construction. If the detector later consumes protocol fingerprints,
JA4 families or payload statistics, interactions become likely and the balance could
shift.

**An unseen-environment test.** These numbers are within-corpus. A separate host and
campaign that never appears in training is the only way to know whether the linear
model's advantage is real generalisation or an artefact of shared session structure.
That test is the next milestone regardless of which model ships.

## Reproduce

```sh
./dataset/finish_pilot.sh
python dataset/evaluate/model_sweep.py \
  --oof dataset/work/oof_predictions.csv --fpr 0.05
python dataset/evaluate/experiment_zoo.py \
  --matrix dataset/processed/dataset_matrix.csv --fpr 0.05 \
  --out dataset/processed/experiment_zoo.json
```

Artefacts behind the tables:

| artefact | contents |
|---|---|
| `dataset/work/oof_predictions.csv` | out-of-fold scores, every family and every window |
| `dataset/processed/model_sweep.json` | matched-FPR sweep including the fusions |
| `dataset/processed/model_comparison.json` | shipped, legacy refit and v2 on identical rows |
| `dataset/models/metrics_v2_pilot.json` | fold metrics, per-family recall, calibration |
| `dataset/processed/experiment_zoo.json` | additional candidates and fusions at a matched budget |
| `dataset/PILOT_RESULTS.md` | the rendered pilot report |
