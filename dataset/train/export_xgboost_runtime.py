"""
Export the combined-corpus XGBoost detector to the safe JSON runtime contract.

The training corpus combines the legacy 2,636-row CTU/lab corpus with the 618-row
Windows 11 hard pilot (3,254 rows, 58 source groups).  The exporter trains the
same XGBoost configuration used by ``dataset/train/train_v1.py`` on the full
combined matrix and serializes the boosted trees as plain JSON.  No pickle,
joblib, native shared object, or ONNX runtime is required by the endpoint.

Runtime scoring uses the decoded tree arrays directly.  Feature transforms and
excluded host-context features match ``uncloak.detection.model.C2Predictor``.

Usage:
    python dataset/train/export_xgboost_runtime.py \
        --dataset data/samples/uncloak_combined_dataset_v1.csv \
        --metrics dataset/models/metrics_combined_v1.json \
        --oof dataset/work/oof_combined_v1.csv \
        --out src/uncloak/detection/c2_model_v2.json
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "dataset"))
sys.path.insert(0, str(PROJECT_ROOT / "dataset" / "train"))

import train_v1  # noqa: E402
from common import FEATURE_NAMES_V1  # noqa: E402

MODEL_VERSION = "c2_model_v2_combined_xgboost"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def compact_tree(tree: dict[str, Any]) -> dict[str, Any]:
    """Keeps only the fields needed for exact tree traversal and leaf scoring."""
    left = [int(v) for v in tree["left_children"]]
    right = [int(v) for v in tree["right_children"]]
    features: list[int] = []
    thresholds: list[float] = []
    leaves: list[float] = []
    default_left: list[int] = []
    for idx, child in enumerate(left):
        is_leaf = child == -1
        features.append(-1 if is_leaf else int(tree["split_indices"][idx]))
        # XGBoost compares float32 feature values against float32 split thresholds.
        # Round through float32 here so pure-Python traversal matches Booster exactly.
        thresholds.append(0.0 if is_leaf else float(np.float32(tree["split_conditions"][idx])))
        leaves.append(0.0 if not is_leaf else float(np.float32(tree["split_conditions"][idx])))
        default_left.append(0 if is_leaf else int(tree["default_left"][idx]))
    return {
        "left": left,
        "right": right,
        "feature": features,
        "threshold": thresholds,
        "leaf": leaves,
        "default_left": default_left,
    }


def compute_thresholds(oof_path: Path | None, dataset_rows: list[dict[str, Any]]) -> dict[str, float]:
    """Derives model operating thresholds from grouped out-of-fold XGBoost scores."""
    default = {"high": 0.97, "critical": 0.985, "evaluating": 0.75}
    if not oof_path or not oof_path.is_file():
        return default
    labels = np.array([int(r["label"]) for r in dataset_rows], dtype=np.int64)
    scores: dict[int, float] = {}
    with oof_path.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            if row.get("model") == "xgboost":
                scores[int(row["row_index"])] = float(row["score"])
    if len(scores) != len(dataset_rows):
        return default
    values = np.array([scores[i] for i in range(len(dataset_rows))], dtype=np.float64)
    benign = values[labels == 0]
    if not len(benign):
        return default
    # 5% false-positive budget for alert/HIGH; 2.8% budget for CRITICAL.
    high = round(float(np.quantile(benign, 0.95)), 6)
    critical = round(float(np.quantile(benign, 0.972)), 6)
    return {"high": max(high, 0.90), "critical": max(critical, high + 0.005), "evaluating": 0.75}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export combined XGBoost detector as safe runtime JSON.")
    parser.add_argument("--dataset", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--metrics", type=Path, default=None)
    parser.add_argument("--oof", type=Path, default=None)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)

    rows = train_v1.load_matrix(args.dataset)
    x = train_v1.build_features(rows, mask_host_context=True)
    y = np.array([int(r["label"]) for r in rows], dtype=np.int64)
    model = train_v1.build_xgboost(args.seed).fit(x, y)
    booster = model.get_booster()
    raw = json.loads(booster.save_raw("json"))

    learner = raw["learner"]
    param = learner["learner_model_param"]
    base_score = float(str(param["base_score"]).strip("[]"))
    base_margin = math.log(base_score / (1.0 - base_score)) if 0.0 < base_score < 1.0 else base_score
    trees = [compact_tree(t) for t in learner["gradient_booster"]["model"]["trees"]]
    thresholds = compute_thresholds(args.oof, rows)

    metrics: dict[str, Any] = {}
    if args.metrics and args.metrics.is_file():
        payload = json.loads(args.metrics.read_text(encoding="utf-8"))
        chosen = payload.get("models", {}).get("xgboost")
        if chosen:
            metrics = {
                "roc_auc": chosen.get("roc_auc"),
                "pr_auc": chosen.get("pr_auc"),
                "prevalence": chosen.get("prevalence"),
                "operating_threshold": chosen.get("operating_threshold"),
                "recall_at_fp_budget": chosen.get("recall_at_fp_budget"),
                "recall_by_family": chosen.get("recall_by_family"),
                "recall_by_framework": chosen.get("recall_by_framework"),
                "all_candidates": {
                    name: {
                        "roc_auc": value.get("roc_auc"),
                        "pr_auc": value.get("pr_auc"),
                        "operating_threshold": value.get("operating_threshold"),
                        "recall_at_fp_budget": value.get("recall_at_fp_budget"),
                    }
                    for name, value in payload.get("models", {}).items()
                },
            }

    sources = sorted({str(r.get("source_dataset") or "") for r in rows})
    payload = {
        "model_version": MODEL_VERSION,
        "model_type": "xgboost_json",
        "schema": "UncloakFeatureSchemaV1",
        "feature_names": list(FEATURE_NAMES_V1),
        "transforms": dict.fromkeys(train_v1.LOG1P_FEATURES, "log1p"),
        "excluded_features": ["proc_signed", "proc_path_class"],
        "base_margin": base_margin,
        "trees": trees,
        "thresholds": thresholds,
        "alert_threshold": thresholds["high"],
        "training": {
            "dataset_path": args.dataset.name,
            "dataset_sha256": sha256_file(args.dataset),
            "n_rows": len(rows),
            "n_c2": int((y == 1).sum()),
            "n_benign": int((y == 0).sum()),
            "n_groups": len({str(r.get("session_id") or "") for r in rows}),
            "prevalence": round(float(y.mean()), 4),
            "sources": sources,
            "validation": "StratifiedGroupKFold(n_splits=5, group=session_id)",
            "seed": args.seed,
            "n_estimators": len(trees),
            "trained_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
        "metrics": metrics,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8")
    print(f"wrote {args.out} ({args.out.stat().st_size} bytes, {len(trees)} trees, thresholds={thresholds})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
