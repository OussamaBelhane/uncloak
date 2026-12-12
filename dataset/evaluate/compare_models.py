"""
Compares three detectors on the same hard evaluation rows.

The question this answers is not "is the new model good". It is "does the new
data change the outcome". Three scorers run on identical rows of the new corpus:

1. ``shipped``  the v1 logistic model that ships in ``data/samples``, trained on
   the legacy corpus before any of this work started.
2. ``legacy``   the same model class retrained from scratch on the legacy corpus
   with the current code, so the comparison is not an artefact of one old file.
3. ``v2``       the new detector, scored out-of-fold, so no row ever receives a
   score from a model that saw it.

All three use Schema v1 features and the same host-context masking, so the only
difference is the training data.

Operating points are fixed false-positive rates on the benign rows, because a
threshold that produces alerts a SOC cannot staff is not an operating point.

Usage:

    python dataset/evaluate/compare_models.py \
        --matrix dataset/processed/dataset_matrix.csv \
        --oof dataset/work/oof_predictions.csv \
        --out dataset/processed/model_comparison.json
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Any, Optional

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "dataset"))
sys.path.insert(0, str(PROJECT_ROOT / "dataset" / "train"))
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from common import FEATURE_NAMES_V1  # noqa: E402

import train_v1  # noqa: E402
from splits import assert_no_group_leakage  # noqa: E402

FPR_POINTS: tuple[float, ...] = (0.01, 0.05)


def load_rows(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open(encoding="utf-8", newline="") as fh:
        for raw in csv.DictReader(fh):
            row = dict(raw)
            row["label"] = int(float(raw["label"]))
            for name in FEATURE_NAMES_V1:
                row[name] = float(raw[name])
            rows.append(row)
    return rows


def threshold_at_fpr(y_true: np.ndarray, score: np.ndarray, fpr: float) -> Optional[float]:
    benign = np.sort(score[y_true == 0])[::-1]
    if benign.size == 0:
        return None
    allowed = int(np.floor(fpr * benign.size))
    if allowed <= 0:
        return float(benign[0]) + 1e-9
    return float(benign[allowed - 1])


def recall_at(y_true: np.ndarray, score: np.ndarray, threshold: Optional[float]) -> float:
    if threshold is None:
        return 0.0
    positives = y_true == 1
    if positives.sum() == 0:
        return 0.0
    return float((score[positives] >= threshold).mean())


def evaluate(name: str, y_true: np.ndarray, score: np.ndarray, thresholds: dict[str, float]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "rows": int(y_true.size),
        "c2_rows": int((y_true == 1).sum()),
        "benign_rows": int((y_true == 0).sum()),
        "roc_auc": round(train_v1.roc_auc(y_true, score), 4),
        "pr_auc": round(train_v1.pr_auc(y_true, score), 4),
        "benign_mean_score": round(float(score[y_true == 0].mean()), 4),
        "c2_mean_score": round(float(score[y_true == 1].mean()), 4) if (y_true == 1).any() else None,
        "operating_points": {},
    }
    for label, threshold in thresholds.items():
        result["operating_points"][label] = {
            "threshold": round(threshold, 4) if threshold is not None else None,
            "recall": round(recall_at(y_true, score, threshold), 4),
        }
    return result


def legacy_scores(matrix: Path, rows: list[dict[str, Any]]) -> tuple[np.ndarray, np.ndarray]:
    """Retrains the shipped model class on the legacy corpus and scores the new rows."""
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler

    legacy = load_rows(matrix)
    y_legacy = np.array([row["label"] for row in legacy], dtype=np.int64)
    x_legacy = train_v1.build_features(legacy, mask_host_context=True)
    x_new = train_v1.build_features(rows, mask_host_context=True)

    model = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(max_iter=3000, class_weight="balanced", random_state=7)),
    ]).fit(x_legacy, y_legacy)
    return model.predict_proba(x_new)[:, 1], y_legacy


def shipped_recipe_delta(model_path: Path, legacy_matrix: Path) -> Optional[dict[str, Any]]:
    """
    Checks whether the shipped model is exactly a refit of the documented recipe.

    The comparison reports a legacy-retrained baseline beside the shipped model. If
    the two are the same model, which happens when the shipped artefact was built
    from the legacy corpus with the documented recipe, the two rows in the results
    table are identical and a reader would reasonably suspect a scoring bug. This
    measures the coefficient distance so the artefact states which of the two it is.
    """
    if not model_path.is_file() or not legacy_matrix.is_file():
        return None
    try:
        model = json.loads(model_path.read_text(encoding="utf-8"))
        if model.get("model_type") != "logistic_regression":
            return None
        legacy = load_rows(legacy_matrix)
        y_legacy = np.array([row["label"] for row in legacy], dtype=np.int64)
        x_legacy = train_v1.build_features(legacy, mask_host_context=True)
        pipe = train_v1.build_logistic(7).fit(x_legacy, y_legacy)
        coef_list, intercept = train_v1.fold_scaler_into_weights(pipe)
        coef = np.array(coef_list)
        return {
            "max_abs_coef_delta": float(np.max(np.abs(np.array(model["coef"]) - coef))),
            "abs_intercept_delta": float(abs(float(model["intercept"]) - intercept)),
        }
    except Exception as exc:  # noqa: BLE001 - a diagnostic must never fail the run
        return {"error": f"{type(exc).__name__}: {exc}"}


def shipped_scores(model_path: Path, rows: list[dict[str, Any]]) -> np.ndarray:
    from uncloak.detection.model import C2Predictor

    predictor = C2Predictor(model_path)
    raw = np.array([[row[name] for name in FEATURE_NAMES_V1] for row in rows], dtype=np.float64)
    # Batch path of the shipped predictor. It applies the model's own declared
    # transforms, so no preprocessing is duplicated here.
    return np.asarray(predictor._score_matrix(raw, host_context_known=True), dtype=np.float64)


def load_oof(path: Path, model_name: str, row_count: int) -> np.ndarray:
    scores = np.full(row_count, np.nan)
    with path.open(encoding="utf-8", newline="") as fh:
        for raw in csv.DictReader(fh):
            if raw["model"] != model_name:
                continue
            scores[int(raw["row_index"])] = float(raw["score"])
    return scores


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Compare shipped, legacy-trained and v2 detectors.")
    parser.add_argument("--matrix", type=Path, required=True)
    parser.add_argument("--oof", type=Path, required=True)
    parser.add_argument("--legacy", type=Path, default=PROJECT_ROOT / "data" / "samples" / "uncloak_master_dataset_v1.csv")
    parser.add_argument("--model", type=Path, default=PROJECT_ROOT / "data" / "samples" / "c2_model_v1.json")
    parser.add_argument("--oof-model", default="logistic_regression")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)

    rows = load_rows(args.matrix)
    y_true = np.array([row["label"] for row in rows], dtype=np.int64)
    print(f"evaluation rows={len(rows)} benign={int((y_true == 0).sum())} c2={int((y_true == 1).sum())}")

    shipped = shipped_scores(args.model, rows)
    legacy, y_legacy = legacy_scores(args.legacy, rows)
    reproduction = shipped_recipe_delta(args.model, args.legacy)
    v2 = load_oof(args.oof, args.oof_model, len(rows))
    covered = ~np.isnan(v2)
    if covered.sum() != len(rows):
        print(f"note: v2 out-of-fold scores cover {int(covered.sum())} of {len(rows)} rows")

    # Thresholds are set on the benign scores of exactly the rows that will be
    # scored, so every detector sits at the same false-positive rate.
    thresholds = {}
    for fpr in FPR_POINTS:
        thresholds[f"fpr_{fpr:g}"] = threshold_at_fpr(y_true, shipped, fpr)

    results: dict[str, Any] = {
        "evaluation": {
            "rows": len(rows),
            "c2_rows": int((y_true == 1).sum()),
            "benign_rows": int((y_true == 0).sum()),
            "prevalence": round(float(y_true.mean()), 4),
            "sessions": len({row["session_id"] for row in rows}),
            "hosts": sorted({row["host_id"] for row in rows}),
            "legacy_rows": int(y_legacy.size),
            "legacy_prevalence": round(float(y_legacy.mean()), 4),
            "shipped_vs_legacy_refit": reproduction,
        },
        "models": {},
    }

    for name, score, mask in (
        ("shipped_v1", shipped, np.ones(len(rows), dtype=bool)),
        ("legacy_retrained", legacy, np.ones(len(rows), dtype=bool)),
        ("v2_hard_data", v2, covered),
    ):
        if mask.sum() == 0:
            continue
        own = {
            f"fpr_{fpr:g}": threshold_at_fpr(y_true[mask], score[mask], fpr)
            for fpr in FPR_POINTS
        }
        own["fixed_0.70"] = 0.70
        results["models"][name] = evaluate(name, y_true[mask], score[mask], own)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(results, indent=2), encoding="utf-8")

    print()
    print("| model | ROC-AUC | PR-AUC | recall at 1% FPR | recall at 5% FPR | benign mean | c2 mean |")
    print("|---|---|---|---|---|---|---|")
    for name, payload in results["models"].items():
        print(
            f"| {name} | {payload['roc_auc']:.3f} | {payload['pr_auc']:.3f} | "
            f"{payload['operating_points']['fpr_0.01']['recall']:.3f} | "
            f"{payload['operating_points']['fpr_0.05']['recall']:.3f} | "
            f"{payload['benign_mean_score']:.3f} | {payload['c2_mean_score']:.3f} |"
        )
    print()
    print(f"written: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
