"""
Safe training pipeline for the Uncloak C2 detector (Feature Schema v1).

Trains two models on ``data/samples/uncloak_master_dataset_v1.csv``:

* a balanced logistic regression whose ``StandardScaler`` is folded into raw
  coefficients and exported as plain JSON (``c2_model_v1.json``);
* a calibrated, balanced Random Forest exported as ONNX (``c2_model_v1.onnx``).

Evaluation uses ``GroupKFold`` grouped by ``source_id`` so that sliding windows
from the same host / PCAP never appear in both train and test folds (stratified
split when the column is absent).

No pickle / joblib serialization is used anywhere.

Usage::

    python -m uncloak.detection.train \\
        --input data/samples/uncloak_master_dataset_v1.csv \\
        --output data/samples/c2_model_v1.json
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import logging
import math
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

from uncloak.detection.model import FEATURE_NAMES_V1, LOG1P_FEATURES

logger = logging.getLogger("uncloak.detection.train")

LABEL_COLUMN = "label"
GROUP_COLUMN = "source_id"
ALERT_THRESHOLD = 0.70  # threat_score >= 0.70 is a high-risk alert in the SOC UI
MODEL_VERSION = "c2_model_v1"

# Host-context features excluded by default: in the master dataset 94% of rows are offline
# PCAP windows with no process context (proc_signed=0, proc_path_class=3) and 83% of them are
# C2, so the model would learn "no host context => C2" (a dataset shortcut) instead of beacon
# behaviour. Excluded features are neutralized (held constant), keeping the 12-dim contract.
DEFAULT_EXCLUDED_FEATURES = ("proc_signed", "proc_path_class")


# --------------------------------------------------------------------------
# Data loading
# --------------------------------------------------------------------------
@dataclass
class Dataset:
    X: np.ndarray
    y: np.ndarray
    groups: np.ndarray | None
    alert_keys: np.ndarray  # one key per monitored (host, process, destination) channel
    sha256: str
    n_rows: int
    feature_names: list[str] = field(default_factory=lambda: list(FEATURE_NAMES_V1))


def load_dataset(path: Path) -> Dataset:
    """Reads a Feature Schema v1 CSV, validating the frozen column contract."""
    raw = path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    rows = list(csv.DictReader(raw.decode("utf-8").splitlines()))
    if not rows:
        raise ValueError(f"{path} contains no rows")
    header = set(rows[0].keys())
    missing = [c for c in [*FEATURE_NAMES_V1, LABEL_COLUMN] if c not in header]
    if missing:
        raise ValueError(f"{path} is missing Feature Schema v1 columns: {missing}")

    x_mat = np.array([[float(r[name]) for name in FEATURE_NAMES_V1] for r in rows], dtype=np.float64)
    y = np.array([int(float(r[LABEL_COLUMN])) for r in rows], dtype=np.int64)
    if not np.all(np.isfinite(x_mat)):
        raise ValueError("Non-finite feature values found in dataset")
    if set(np.unique(y)) - {0, 1}:
        raise ValueError("Label column must only contain 0 / 1")
    groups = np.array([r[GROUP_COLUMN] for r in rows]) if GROUP_COLUMN in header else None
    key_cols = [c for c in (GROUP_COLUMN, "proc_name", "remote_ip", "remote_port") if c in header]
    if key_cols:
        alert_keys = np.array(["|".join(r[c] for c in key_cols) for r in rows])
    else:
        alert_keys = np.array([str(i) for i in range(len(rows))])
    return Dataset(X=x_mat, y=y, groups=groups, alert_keys=alert_keys, sha256=sha, n_rows=len(rows))


# --------------------------------------------------------------------------
# Feature transform shared with the runtime predictor
# --------------------------------------------------------------------------
def transform_features(matrix: np.ndarray, excluded: tuple[str, ...] = ()) -> np.ndarray:
    """log1p on heavy-tailed features (same transform applied by C2Predictor).

    Excluded features are set to 0 so the models cannot use them (zero weight / no split).
    """
    xt = np.array(matrix, dtype=np.float64, copy=True)
    for name in LOG1P_FEATURES:
        j = FEATURE_NAMES_V1.index(name)
        xt[:, j] = np.log1p(np.clip(xt[:, j], 0.0, None))
    for name in excluded:
        xt[:, FEATURE_NAMES_V1.index(name)] = 0.0
    return xt


# --------------------------------------------------------------------------
# Models
# --------------------------------------------------------------------------
def build_linear_model(seed: int) -> Any:
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler

    return Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(class_weight="balanced", max_iter=2000, C=1.0, random_state=seed)),
    ])


def build_forest_model(seed: int, n_train: int) -> Any:
    from sklearn.calibration import CalibratedClassifierCV
    from sklearn.ensemble import RandomForestClassifier

    forest = RandomForestClassifier(
        n_estimators=200,
        max_depth=8,
        min_samples_leaf=3,
        class_weight="balanced",
        random_state=seed,
        n_jobs=-1,
    )
    cv = 3 if n_train >= 60 else 2
    return CalibratedClassifierCV(forest, method="sigmoid", cv=cv)


# --------------------------------------------------------------------------
# Metrics
# --------------------------------------------------------------------------
def observed_host_days(matrix: np.ndarray, groups: np.ndarray) -> float:
    """
    Approximate monitored time (in host-days) covered by benign windows.

    Consecutive sliding windows overlap by n_bursts - 1 bursts, so a source with
    W windows spans roughly (W + median(n_bursts) - 1) * median(iat_median) seconds.
    """
    i_n = FEATURE_NAMES_V1.index("n_bursts")
    i_iat = FEATURE_NAMES_V1.index("iat_median")
    total_sec = 0.0
    for g in np.unique(groups):
        m = groups == g
        span = (m.sum() + float(np.median(matrix[m, i_n])) - 1.0) * float(np.median(matrix[m, i_iat]))
        total_sec += max(span, 3600.0)  # never count less than one hour per host
    return total_sec / 86400.0


def fold_metrics(
    y_true: np.ndarray,
    proba: np.ndarray,
    x_test: np.ndarray,
    groups_test: np.ndarray | None,
    keys_test: np.ndarray | None = None,
    threshold: float = ALERT_THRESHOLD,
) -> dict[str, float]:
    """
    Window-level PR-AUC / ROC-AUC / precision / recall at ``threshold``.

    FP/host/day counts false alerts the way a SOC sees them: one alert per benign
    (host, process, destination) channel, divided by the benign host-days observed.
    """
    from sklearn.metrics import (
        average_precision_score,
        precision_score,
        recall_score,
        roc_auc_score,
    )

    pred = (proba >= threshold).astype(int)
    both = len(np.unique(y_true)) == 2
    benign = y_true == 0
    fp_mask = (pred == 1) & benign
    if keys_test is not None:
        fp = int(len(np.unique(keys_test[fp_mask])))
    else:
        fp = int(fp_mask.sum())
    if groups_test is not None and benign.any():
        days = observed_host_days(x_test[benign], groups_test[benign])
        fp_host_day = fp / days if days > 0 else float("nan")
    else:
        fp_host_day = float("nan")
    return {
        "pr_auc": float(average_precision_score(y_true, proba)) if both else float("nan"),
        "roc_auc": float(roc_auc_score(y_true, proba)) if both else float("nan"),
        "precision": float(precision_score(y_true, pred, zero_division=0)),
        "recall": float(recall_score(y_true, pred, zero_division=0)),
        "fp": float(fp),
        "fp_per_host_day": float(fp_host_day),
    }


def make_splits(ds: Dataset, n_splits: int, seed: int) -> tuple[str, list[tuple[np.ndarray, np.ndarray]]]:
    if ds.groups is not None and len(np.unique(ds.groups)) >= n_splits:
        from sklearn.model_selection import GroupKFold

        try:
            splitter = GroupKFold(n_splits=n_splits, shuffle=True, random_state=seed)
        except TypeError:  # scikit-learn < 1.6
            splitter = GroupKFold(n_splits=n_splits)
        return f"GroupKFold(n_splits={n_splits}, groups=source_id)", list(
            splitter.split(ds.X, ds.y, groups=ds.groups)
        )
    from sklearn.model_selection import StratifiedKFold

    splitter = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=seed)
    return f"StratifiedKFold(n_splits={n_splits}) [no source_id column]", list(splitter.split(ds.X, ds.y))


def cross_validate(
    ds: Dataset, n_splits: int, seed: int, excluded: tuple[str, ...] = DEFAULT_EXCLUDED_FEATURES
) -> tuple[str, dict[str, list[dict[str, float]]]]:
    xt = transform_features(ds.X, excluded)
    scheme, splits = make_splits(ds, n_splits, seed)
    results: dict[str, list[dict[str, float]]] = {"logistic_regression": [], "random_forest": []}
    for train_idx, test_idx in splits:
        if len(np.unique(ds.y[train_idx])) < 2:
            continue
        g_test = ds.groups[test_idx] if ds.groups is not None else None
        k_test = ds.alert_keys[test_idx]
        lin = build_linear_model(seed).fit(xt[train_idx], ds.y[train_idx])
        results["logistic_regression"].append(
            fold_metrics(ds.y[test_idx], lin.predict_proba(xt[test_idx])[:, 1], ds.X[test_idx], g_test, k_test)
        )
        rf = build_forest_model(seed, len(train_idx)).fit(xt[train_idx], ds.y[train_idx])
        results["random_forest"].append(
            fold_metrics(ds.y[test_idx], rf.predict_proba(xt[test_idx])[:, 1], ds.X[test_idx], g_test, k_test)
        )
    return scheme, results


def summarize(folds: list[dict[str, float]]) -> dict[str, dict[str, float]]:
    out: dict[str, dict[str, float]] = {}
    for key in ("pr_auc", "roc_auc", "precision", "recall", "fp_per_host_day"):
        vals = np.array([f[key] for f in folds], dtype=float)
        vals = vals[np.isfinite(vals)]
        out[key] = {
            "mean": round(float(vals.mean()), 4) if len(vals) else float("nan"),
            "std": round(float(vals.std()), 4) if len(vals) else float("nan"),
        }
    return out


# --------------------------------------------------------------------------
# Export
# --------------------------------------------------------------------------
def fold_scaler_into_weights(pipeline: Any) -> tuple[list[float], float]:
    """z = w·((t(x) - mu) / sigma) + b  ==>  z = (w/sigma)·t(x) + (b - sum(w*mu/sigma))."""
    scaler = pipeline.named_steps["scaler"]
    clf = pipeline.named_steps["clf"]
    w = clf.coef_[0]
    sigma = np.where(scaler.scale_ == 0, 1.0, scaler.scale_)
    coef = w / sigma
    intercept = float(clf.intercept_[0] - np.sum(w * scaler.mean_ / sigma))
    return [round(float(c), 10) for c in coef], round(intercept, 10)


def export_json(
    path: Path,
    pipeline: Any,
    ds: Dataset,
    scheme: str,
    cv_summary: dict[str, Any],
    onnx_path: Path | None,
    excluded: tuple[str, ...] = DEFAULT_EXCLUDED_FEATURES,
) -> dict[str, Any]:
    coef, intercept = fold_scaler_into_weights(pipeline)
    for name in excluded:  # exactly zero (constant column during training)
        coef[FEATURE_NAMES_V1.index(name)] = 0.0
    xt = transform_features(ds.X)
    benign = xt[ds.y == 0]
    payload: dict[str, Any] = {
        "model_version": MODEL_VERSION,
        "model_type": "logistic_regression",
        "schema": "UncloakFeatureSchemaV1",
        "feature_names": list(FEATURE_NAMES_V1),
        "transforms": dict.fromkeys(LOG1P_FEATURES, "log1p"),
        "coef": coef,
        "intercept": intercept,
        "scaler_folded": True,
        # Baseline (benign median, transformed space) used for per-alert contributions
        "baseline": [round(float(v), 6) for v in np.median(benign, axis=0)],
        "alert_threshold": ALERT_THRESHOLD,
        "class_weight": "balanced",
        "excluded_features": list(excluded),
        "training": {
            "dataset_sha256": ds.sha256,
            "n_rows": ds.n_rows,
            "n_c2": int(ds.y.sum()),
            "n_benign": int((ds.y == 0).sum()),
            "n_groups": int(len(np.unique(ds.groups))) if ds.groups is not None else None,
            "validation": scheme,
            "trained_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
        "cv_metrics": cv_summary,
        "onnx_companion": onnx_path.name if onnx_path else None,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def export_onnx(
    path: Path,
    model: Any,
    baseline: list[float],
    cv_summary: dict[str, Any],
    excluded: tuple[str, ...] = DEFAULT_EXCLUDED_FEATURES,
) -> bool:
    """Exports the calibrated Random Forest to ONNX. Returns False if skl2onnx is unavailable."""
    try:
        from skl2onnx import to_onnx
    except ImportError:
        logger.warning("skl2onnx not installed: skipping ONNX export (JSON model still written)")
        return False
    sample = np.zeros((1, len(FEATURE_NAMES_V1)), dtype=np.float32)
    onx = to_onnx(model, sample, options={id(model): {"zipmap": False}}, target_opset=17)
    meta = {
        "model_version": MODEL_VERSION,
        "model_type": "calibrated_random_forest",
        "feature_names": json.dumps(list(FEATURE_NAMES_V1)),
        "transforms": json.dumps(dict.fromkeys(LOG1P_FEATURES, "log1p")),
        "baseline": json.dumps(baseline),
        "alert_threshold": str(ALERT_THRESHOLD),
        "excluded_features": json.dumps(list(excluded)),
        "cv_metrics": json.dumps(cv_summary),
    }
    for k, v in meta.items():
        entry = onx.metadata_props.add()
        entry.key, entry.value = k, v
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(onx.SerializeToString())
    return True


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def _fmt(m: dict[str, float]) -> str:
    return f"{m['mean']:.4f} ± {m['std']:.4f}" if math.isfinite(m["mean"]) else "n/a"


def print_report(scheme: str, results: dict[str, list[dict[str, float]]], summary: dict[str, Any]) -> None:
    print(f"\nValidation: {scheme}")
    for model_name, folds in results.items():
        print(f"\n[{model_name}]  threshold = {ALERT_THRESHOLD:.2f}")
        print(f"  {'fold':<6}{'PR-AUC':>9}{'ROC-AUC':>9}{'Precision':>11}{'Recall':>9}{'FP/host/day':>13}")
        for i, f in enumerate(folds, 1):
            print(
                f"  {i:<6}{f['pr_auc']:>9.4f}{f['roc_auc']:>9.4f}{f['precision']:>11.4f}"
                f"{f['recall']:>9.4f}{f['fp_per_host_day']:>13.3f}"
            )
        s = summary[model_name]
        print(
            f"  mean  PR-AUC {_fmt(s['pr_auc'])} | ROC-AUC {_fmt(s['roc_auc'])} | "
            f"Precision {_fmt(s['precision'])} | Recall {_fmt(s['recall'])} | "
            f"FP/host/day {_fmt(s['fp_per_host_day'])}"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Train the Uncloak C2 detector (Feature Schema v1).")
    parser.add_argument("--input", required=True, type=Path, help="Feature Schema v1 CSV dataset")
    parser.add_argument("--output", required=True, type=Path, help="Output JSON weights (c2_model_v1.json)")
    parser.add_argument("--onnx-output", type=Path, default=None, help="Output ONNX model (default: <output>.onnx)")
    parser.add_argument("--no-onnx", action="store_true", help="Skip ONNX export")
    parser.add_argument("--folds", type=int, default=5, help="Number of cross-validation folds (default 5)")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--exclude-features",
        default=",".join(DEFAULT_EXCLUDED_FEATURES),
        help="Comma-separated features to neutralize (default: proc_signed,proc_path_class; '' keeps all 12)",
    )
    args = parser.parse_args(argv)
    excluded = tuple(f.strip() for f in args.exclude_features.split(",") if f.strip())
    unknown = [f for f in excluded if f not in FEATURE_NAMES_V1]
    if unknown:
        parser.error(f"unknown features in --exclude-features: {unknown}")

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    ds = load_dataset(args.input)
    print(
        f"Dataset: {args.input} | rows={ds.n_rows} | C2={int(ds.y.sum())} | benign={int((ds.y == 0).sum())}"
        + (f" | source_id groups={len(np.unique(ds.groups))}" if ds.groups is not None else "")
    )

    print(f"Excluded (neutralized) features: {', '.join(excluded) if excluded else 'none'}")
    scheme, results = cross_validate(ds, args.folds, args.seed, excluded)
    summary = {name: summarize(folds) for name, folds in results.items()}
    print_report(scheme, results, summary)

    # Final models on the full dataset
    xt = transform_features(ds.X, excluded)
    linear = build_linear_model(args.seed).fit(xt, ds.y)
    onnx_path = None if args.no_onnx else (args.onnx_output or args.output.with_suffix(".onnx"))
    written_onnx = False
    payload_baseline = [round(float(v), 6) for v in np.median(transform_features(ds.X)[ds.y == 0], axis=0)]
    if onnx_path is not None:
        forest = build_forest_model(args.seed, len(ds.y)).fit(xt, ds.y)
        written_onnx = export_onnx(onnx_path, forest, payload_baseline, summary["random_forest"], excluded)
    export_json(args.output, linear, ds, scheme, summary, onnx_path if written_onnx else None, excluded)

    print(f"\nJSON weights written: {args.output}")
    if written_onnx:
        print(f"ONNX model written:   {onnx_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
