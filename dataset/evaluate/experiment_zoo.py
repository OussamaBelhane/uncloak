"""
Tests model families that are not in the shipped trainer, judged the same way.

Four candidates are worth the compute on this corpus, and each one tests a
different hypothesis rather than being another algorithm of the same shape.

- logistic on polynomial features: the linear model's measured weakness is a
  family whose interval distribution is bimodal. A degree-2 expansion gives the
  linear score interaction terms, which is the cheapest way to express that
  without giving up cross-session stability.
- linear discriminant analysis with shrinkage: a different estimator for the same
  linear boundary. If it matches logistic regression the result is not an artefact
  of the logistic loss, and it is cheaper to justify to an analyst.
- a small multilayer perceptron with strong regularisation: the only way to obtain
  feature interactions without axis-aligned splits.
- an isolation forest trained on benign rows only: a genuinely different
  hypothesis, that supervised labels are not needed and anomaly scoring transfers
  better across attack families. It is semi-supervised, so it is labelled as such
  and compared on the same threshold rule as everything else.

Every candidate produces out-of-fold scores on the same stratified grouped folds,
then picks its threshold from its own benign scores at a chosen false-positive
rate. Usage:

    python dataset/evaluate/experiment_zoo.py \
        --matrix dataset/processed/dataset_matrix.csv \
        --fpr 0.05 --out dataset/processed/experiment_zoo.json
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from pathlib import Path
from typing import Any, Callable, Optional

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score
from scipy.stats import rankdata

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "dataset"))
sys.path.insert(0, str(PROJECT_ROOT / "dataset" / "train"))

import train_v1  # noqa: E402
from common import FEATURE_NAMES_V1  # noqa: E402
from splits import feasible_stratified_folds, stratified_group_kfold  # noqa: E402


class BenignOnlyScorer:
    """
    Wraps an unsupervised detector so it can be evaluated like a classifier.

    The detector is fitted on benign rows only. Its anomaly score is mapped through
    a logistic so the output looks like a probability, which keeps the evaluation
    code identical. The mapping is monotone, so ranking, ROC-AUC and every
    threshold-based metric are unaffected by the choice of squashing function.
    """

    def __init__(self, seed: int = 7) -> None:
        from sklearn.ensemble import IsolationForest

        self.model = IsolationForest(
            n_estimators=300,
            max_samples=256,
            contamination="auto",
            random_state=seed,
            n_jobs=2,
        )

    def fit(self, X: np.ndarray, y: np.ndarray) -> "BenignOnlyScorer":
        benign = X[y == 0]
        self.model.fit(benign if len(benign) else X)
        return self

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        anomaly = -self.model.score_samples(X)
        probability = 1.0 / (1.0 + np.exp(-anomaly))
        return np.column_stack([1.0 - probability, probability])


def builders() -> dict[str, Callable[[int], Any]]:
    """Returns the candidate set, including the two reference families."""

    def logistic_poly2(seed: int) -> Any:
        from sklearn.linear_model import LogisticRegression
        from sklearn.pipeline import Pipeline
        from sklearn.preprocessing import PolynomialFeatures, StandardScaler

        return Pipeline([
            ("poly", PolynomialFeatures(degree=2, include_bias=False, interaction_only=False)),
            ("scaler", StandardScaler()),
            ("clf", LogisticRegression(max_iter=5000, class_weight="balanced",
                                       C=0.05, random_state=seed)),
        ])

    def lda_shrinkage(seed: int) -> Any:
        from sklearn.discriminant_analysis import LinearDiscriminantAnalysis
        from sklearn.pipeline import Pipeline
        from sklearn.preprocessing import StandardScaler

        return Pipeline([
            ("scaler", StandardScaler()),
            ("clf", LinearDiscriminantAnalysis(solver="lsqr", shrinkage="auto")),
        ])

    def mlp_small(seed: int) -> Any:
        from sklearn.neural_network import MLPClassifier
        from sklearn.pipeline import Pipeline
        from sklearn.preprocessing import StandardScaler

        return Pipeline([
            ("scaler", StandardScaler()),
            ("clf", MLPClassifier(
                hidden_layer_sizes=(12,),
                activation="relu",
                alpha=3.0,
                learning_rate_init=0.01,
                max_iter=2000,
                early_stopping=True,
                validation_fraction=0.2,
                n_iter_no_change=30,
                random_state=seed,
            )),
        ])

    return {
        "logistic_regression": train_v1.build_logistic,
        "xgboost": train_v1.build_xgboost,
        "logistic_poly2": logistic_poly2,
        "lda_shrinkage": lda_shrinkage,
        "mlp_small": mlp_small,
        "isolation_forest_benign_only": BenignOnlyScorer,
    }


def load_matrix(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open(encoding="utf-8", newline="") as handle:
        for raw in csv.DictReader(handle):
            row = dict(raw)
            row["label"] = int(float(raw["label"]))
            for name in FEATURE_NAMES_V1:
                row[name] = float(raw[name])
            rows.append(row)
    return rows


def matched_fpr(scores: np.ndarray, labels: np.ndarray, families: list[str], fpr: float) -> dict[str, Any]:
    threshold = float(np.quantile(scores[labels == 0], 1.0 - fpr))
    per_family = {}
    for family in sorted({f for f in families if f != "benign"}):
        idx = [i for i, name in enumerate(families) if name == family]
        per_family[family] = round(float(np.mean([scores[i] >= threshold for i in idx])), 4)
    return {
        "threshold": round(threshold, 4),
        "recall_all_c2": round(float(np.mean(scores[labels == 1] >= threshold)), 4),
        "recall_by_family": per_family,
        "benign_alert_rate": round(float(np.mean(scores[labels == 0] >= threshold)), 4),
        "roc_auc": round(float(roc_auc_score(labels, scores)), 4),
        "pr_auc": round(float(average_precision_score(labels, scores)), 4),
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Test additional model families on the pilot corpus.")
    parser.add_argument("--matrix", type=Path, required=True)
    parser.add_argument("--fpr", type=float, default=0.05)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--oof", type=Path, default=None, help="Write out-of-fold scores as CSV")
    args = parser.parse_args(argv)

    rows = load_matrix(args.matrix)
    labels = np.array([r["label"] for r in rows], dtype=np.int64)
    families = [str(r.get("family") or "benign") for r in rows]
    x_all = train_v1.build_features(rows, mask_host_context=True)

    n_folds = feasible_stratified_folds(rows, 5, "session_id", "label")
    folds = stratified_group_kfold(rows, n_folds, "session_id", "label")
    print(f"rows={len(rows)} benign={int((labels == 0).sum())} c2={int((labels == 1).sum())} folds={n_folds}")

    results: dict[str, Any] = {"fpr": args.fpr, "rows": len(rows), "folds": n_folds, "candidates": {}}
    cache: dict[str, np.ndarray] = {}

    for name, builder in builders().items():
        started = time.perf_counter()
        oof = np.full(len(rows), -1.0)
        try:
            for train_idx, test_idx in folds:
                model = builder(args.seed)
                model.fit(x_all[train_idx], labels[train_idx])
                oof[test_idx] = model.predict_proba(x_all[test_idx])[:, 1]
        except Exception as exc:  # noqa: BLE001 - a failed candidate must not stop the sweep
            print(f"  {name}: failed ({type(exc).__name__}: {exc})")
            results["candidates"][name] = {"error": f"{type(exc).__name__}: {exc}"}
            continue
        elapsed = time.perf_counter() - started
        cache[name] = oof
        payload = matched_fpr(oof, labels, families, args.fpr)
        payload["fit_seconds_total"] = round(elapsed, 3)
        results["candidates"][name] = payload

    # Fusions with the reference linear model, rank normalised.
    if "logistic_regression" in cache:
        lin = rankdata(cache["logistic_regression"]) / len(rows)
        for partner in ("xgboost", "mlp_small", "lda_shrinkage"):
            if partner in cache:
                other = rankdata(cache[partner]) / len(rows)
                fused = np.maximum(lin, other)
                payload = matched_fpr(fused, labels, families, args.fpr)
                results["candidates"][f"fusion_max(linear,{partner})"] = payload

    family_names = sorted({f for f in families if f != "benign"})
    header = f"{'candidate':36} {'ROC':>6} {'PR':>6} {'all C2':>7} " + " ".join(f"{f:>9}" for f in family_names)
    print(header)
    print("-" * len(header))
    for name, payload in results["candidates"].items():
        if "error" in payload:
            print(f"{name:36} {payload['error']}")
            continue
        row = (f"{name:36} {payload['roc_auc']:6.3f} {payload['pr_auc']:6.3f} "
               f"{payload['recall_all_c2']:7.3f} ")
        row += " ".join(f"{payload['recall_by_family'][f]:9.3f}" for f in family_names)
        print(row)

    if args.oof and cache:
        args.oof.parent.mkdir(parents=True, exist_ok=True)
        with args.oof.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(["row_index", "session_id", "label", "family", "model", "score"])
            for name, scores in cache.items():
                for index, record in enumerate(rows):
                    writer.writerow([index, record.get("session_id", ""), int(labels[index]),
                                     families[index], name, round(float(scores[index]), 6)])
        print(f"written: {args.oof}")

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        print(f"\nwritten: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
