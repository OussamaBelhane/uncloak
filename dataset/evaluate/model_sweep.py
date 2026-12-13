"""
Compares every trained model family at one matched false-positive rate.

The trainer reports per-family recall at a fixed probability threshold, which is
only meaningful for a calibrated model. A boosted tree is not calibrated by
default, so a fixed 0.7 can make it look blind on a family it actually ranks well,
or the reverse. This script puts every family on the same footing: it picks the
threshold from that model's own benign scores at a chosen false-positive rate, then
measures per-family recall there.

It also tests simple fusions, because a linear model and a boosted tree can fail on
complementary attack families. Fusion is only worth shipping if it beats the best
single model at the same operating point, and the output says which it is.

Usage:

    python dataset/evaluate/model_sweep.py \
        --oof dataset/work/oof_predictions.csv \
        --fpr 0.05 \
        --out dataset/processed/model_sweep.json
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Optional

import numpy as np
from scipy.stats import rankdata
from sklearn.metrics import average_precision_score, roc_auc_score


def load_oof(path: Path) -> tuple[dict[str, np.ndarray], np.ndarray, list[str]]:
    """Reads out-of-fold scores into a per-model score matrix and aligned labels."""
    scores: dict[str, dict[int, float]] = defaultdict(dict)
    meta: dict[int, tuple[int, str]] = {}
    with path.open(encoding="utf-8", newline="") as handle:
        for raw in csv.DictReader(handle):
            index = int(raw["row_index"])
            scores[raw["model"]][index] = float(raw["score"])
            meta[index] = (int(raw["label"]), raw.get("family") or "benign")

    order = sorted(meta)
    labels = np.array([meta[i][0] for i in order], dtype=np.int64)
    families = [meta[i][1] for i in order]
    matrix = {
        name: np.array([values[i] for i in order], dtype=np.float64)
        for name, values in scores.items()
    }
    return matrix, labels, families


def rank_normalise(scores: np.ndarray) -> np.ndarray:
    """Maps scores to (0, 1] by rank so models with different scales can be fused."""
    return rankdata(scores) / float(len(scores))


def evaluate(scores: np.ndarray, labels: np.ndarray, families: list[str], fpr: float) -> dict[str, Any]:
    """Scores one candidate at a threshold chosen from its own benign distribution."""
    benign = scores[labels == 0]
    threshold = float(np.quantile(benign, 1.0 - fpr))
    per_family: dict[str, dict[str, Any]] = {}
    for family in sorted({f for f in families if f != "benign"}):
        idx = [i for i, name in enumerate(families) if name == family]
        caught = sum(1 for i in idx if scores[i] >= threshold)
        per_family[family] = {
            "windows": len(idx),
            "recall": round(caught / len(idx), 4) if idx else None,
        }
    return {
        "roc_auc": round(float(roc_auc_score(labels, scores)), 4),
        "pr_auc": round(float(average_precision_score(labels, scores)), 4),
        "threshold": round(threshold, 4),
        "recall_all_c2": round(float(np.mean(scores[labels == 1] >= threshold)), 4),
        "recall_by_family": per_family,
        "benign_alert_rate": round(float(np.mean(benign >= threshold)), 4),
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Sweep model families at one false-positive rate.")
    parser.add_argument("--oof", type=Path, required=True)
    parser.add_argument("--fpr", type=float, default=0.05)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    matrix, labels, families = load_oof(args.oof)
    if len(labels) == 0:
        print("no out-of-fold rows found", file=sys.stderr)
        return 2

    candidates: dict[str, np.ndarray] = {}
    for name, scores in matrix.items():
        candidates[name] = scores

    ranks = {name: rank_normalise(scores) for name, scores in matrix.items()}
    if "logistic_regression" in ranks and "hist_gradient_boosting" in ranks:
        lin, boost = ranks["logistic_regression"], ranks["hist_gradient_boosting"]
        candidates["fusion_mean(linear,boosting)"] = (lin + boost) / 2.0
        candidates["fusion_max(linear,boosting)"] = np.maximum(lin, boost)

    results = {
        "false_positive_rate": args.fpr,
        "rows": int(len(labels)),
        "benign_rows": int((labels == 0).sum()),
        "c2_rows": int((labels == 1).sum()),
        "families": sorted({f for f in families if f != "benign"}),
        "candidates": {},
    }

    families_seen = sorted({f for f in families if f != "benign"})
    header = f"{'candidate':30} {'ROC':>6} {'PR':>6} {'all C2':>7} " + " ".join(f"{f:>10}" for f in families_seen)
    print(header)
    print("-" * len(header))
    for name, scores in candidates.items():
        payload = evaluate(scores, labels, families, args.fpr)
        results["candidates"][name] = payload
        row = (f"{name:30} {payload['roc_auc']:6.3f} {payload['pr_auc']:6.3f} "
               f"{payload['recall_all_c2']:7.3f} ")
        row += " ".join(f"{payload['recall_by_family'][f]['recall']:10.3f}" for f in families_seen)
        print(row)

    best = max(
        results["candidates"].items(),
        key=lambda item: (item[1]["recall_all_c2"], item[1]["roc_auc"]),
    )
    results["best_at_matched_fpr"] = best[0]
    print()
    print(f"best at a matched {args.fpr:.0%} false-positive rate: {best[0]} "
          f"(C2 recall {best[1]['recall_all_c2']:.3f}, ROC-AUC {best[1]['roc_auc']:.3f})")

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        print(f"written: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
