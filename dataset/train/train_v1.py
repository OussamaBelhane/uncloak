"""
Training and evaluation entrypoint for the Uncloak v2 dataset.

This module deliberately reports numbers a SOC can use, not numbers that flatter
the model:

* recall at a fixed false-positive budget per host per day,
* per-attack-family and per-framework recall,
* calibration (Brier score and a reliability curve),
* ROC-AUC and PR-AUC with the evaluation prevalence stated next to them.

It also refuses to run when the dataset has not passed the acceptance gates.

Usage:

    python dataset/train/train_v1.py --dataset dataset/processed/uncloak_master_v2.csv --dry-run
    python dataset/train/train_v1.py --dataset dataset/processed/uncloak_master_v2.csv \
        --report dataset/processed/dataset_report.json \
        --out-json dataset/models/c2_model_v2.json \
        --out-onnx dataset/models/c2_model_v2.onnx \
        --metrics dataset/models/metrics_v2.json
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

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "dataset"))
sys.path.insert(0, str(PROJECT_ROOT / "dataset" / "train"))

from common import FEATURE_NAMES_V1  # noqa: E402
from splits import (  # noqa: E402
    assert_no_group_leakage,
    class_balance,
    class_group_coverage,
    feasible_stratified_folds,
    group_kfold,
    stratified_group_kfold,
)

# Must match uncloak.detection.model.LOG1P_FEATURES. Verified at runtime.
LOG1P_FEATURES: tuple[str, ...] = (
    "n_bursts",
    "iat_median",
    "iat_iqr_ratio",
    "size_out_median",
    "size_in_median",
    "conn_per_burst",
)

FP_BUDGETS: tuple[float, ...] = (0.1, 0.5, 1.0, 5.0)


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------
def load_matrix(path: Path) -> list[dict[str, Any]]:
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        missing = [c for c in FEATURE_NAMES_V1 if c not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(f"{path} is missing feature columns: {missing}")
        rows: list[dict[str, Any]] = []
        for raw in reader:
            record: dict[str, Any] = {name: float(raw[name]) for name in FEATURE_NAMES_V1}
            record["label"] = int(float(raw["label"]))
            for name in ("session_id", "host_id", "family", "framework", "persona", "os_family"):
                record[name] = raw.get(name, "")
            record["proc_name"] = raw.get("proc_name", "")
            record["remote_ip"] = raw.get("remote_ip", "")
            record["remote_port"] = int(float(raw.get("remote_port", 0) or 0))
            rows.append(record)
    if not rows:
        raise ValueError(f"{path} contains no rows")
    return rows


def verify_feature_contract() -> None:
    """Fails loudly if the dataset contract has drifted from the runtime model."""
    try:
        from uncloak.detection.model import FEATURE_NAMES_V1 as RUNTIME_NAMES
        from uncloak.detection.model import LOG1P_FEATURES as RUNTIME_LOG1P
    except ImportError:
        return
    if tuple(RUNTIME_NAMES) != tuple(FEATURE_NAMES_V1):
        raise AssertionError("dataset feature names have drifted from uncloak.detection.model")
    if tuple(RUNTIME_LOG1P) != tuple(LOG1P_FEATURES):
        raise AssertionError("dataset log1p feature list has drifted from uncloak.detection.model")


def build_features(
    rows: list[dict[str, Any]],
    mask_host_context: bool = True,
) -> np.ndarray:
    matrix = np.array([[float(row[name]) for name in FEATURE_NAMES_V1] for row in rows], dtype=np.float64)
    for name in LOG1P_FEATURES:
        column = FEATURE_NAMES_V1.index(name)
        matrix[:, column] = np.log1p(np.clip(matrix[:, column], 0.0, None))
    if mask_host_context:
        for name in ("proc_signed", "proc_path_class"):
            matrix[:, FEATURE_NAMES_V1.index(name)] = 0.0
    if not np.all(np.isfinite(matrix)):
        raise ValueError("non-finite values in the feature matrix")
    return matrix


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------
def finite_or_none(value: float) -> Optional[float]:
    """Returns ``None`` instead of NaN so a single-class fold cannot poison JSON."""
    return None if value is None or not np.isfinite(value) else round(float(value), 4)


def roc_auc(y_true: np.ndarray, score: np.ndarray) -> float:
    from sklearn.metrics import roc_auc_score

    if len(np.unique(y_true)) < 2:
        return float("nan")
    return float(roc_auc_score(y_true, score))


def pr_auc(y_true: np.ndarray, score: np.ndarray) -> float:
    from sklearn.metrics import average_precision_score

    if len(np.unique(y_true)) < 2:
        return float("nan")
    return float(average_precision_score(y_true, score))


def alert_channels(rows: list[dict[str, Any]], indices: list[int], score: np.ndarray, threshold: float) -> int:
    """Counts distinct (host, process, destination) channels flagged as malicious."""
    if len(score) != len(rows):
        raise ValueError(
            f"score array covers {len(score)} rows but {len(rows)} rows are indexed: "
            "scatter fold scores onto the full row space before scoring"
        )
    channels = {
        (rows[i]["host_id"], rows[i]["proc_name"], rows[i]["remote_ip"], rows[i]["remote_port"])
        for i in indices
        if score[i] >= threshold
    }
    return len(channels)


def recall_at_fp_budget(
    rows: list[dict[str, Any]],
    test_idx: list[int],
    score: np.ndarray,
    benign_host_days: float,
) -> dict[str, Any]:
    """
    For each false-positive budget, returns the lowest threshold that fits the
    budget and the C2 recall achieved at that threshold.
    """
    benign_idx = [i for i in test_idx if rows[i]["label"] == 0]
    c2_idx = [i for i in test_idx if rows[i]["label"] == 1]
    if not benign_idx or not c2_idx or benign_host_days <= 0:
        return {}

    results: dict[str, Any] = {}
    thresholds = np.round(np.arange(0.05, 0.995, 0.01), 3)
    for budget in FP_BUDGETS:
        chosen = None
        for threshold in thresholds:
            fp = alert_channels(rows, benign_idx, score, float(threshold))
            if fp / benign_host_days <= budget:
                # Thresholds ascend, so the first fit is the lowest one allowed
                # by the budget and therefore the one with the highest recall.
                chosen = float(threshold)
                break
        if chosen is None:
            results[f"{budget:g}"] = {"threshold": None, "recall": 0.0, "fp_per_host_day": None}
            continue
        hits = sum(1 for i in c2_idx if score[i] >= chosen)
        fp = alert_channels(rows, benign_idx, score, chosen)
        results[f"{budget:g}"] = {
            "threshold": round(chosen, 3),
            "recall": round(hits / len(c2_idx), 4),
            "fp_per_host_day": round(fp / benign_host_days, 3),
        }
    return results


def per_group_recall(
    rows: list[dict[str, Any]],
    indices: list[int],
    score: np.ndarray,
    threshold: float,
    field: str,
) -> dict[str, dict[str, Any]]:
    if len(score) != len(rows):
        raise ValueError(
            f"score array covers {len(score)} rows but {len(rows)} rows are indexed: "
            "scatter fold scores onto the full row space before scoring"
        )
    buckets: dict[str, list[int]] = defaultdict(list)
    for i in indices:
        if rows[i]["label"] == 1:
            buckets[str(rows[i].get(field) or "unknown")].append(i)
    out: dict[str, dict[str, Any]] = {}
    for name, idx in sorted(buckets.items()):
        hits = sum(1 for i in idx if score[i] >= threshold)
        out[name] = {"windows": len(idx), "recall": round(hits / len(idx), 4)}
    return out


def calibration(y_true: np.ndarray, score: np.ndarray, bins: int = 10) -> dict[str, Any]:
    brier = float(np.mean((score - y_true) ** 2))
    edges = np.linspace(0.0, 1.0, bins + 1)
    table: list[dict[str, Any]] = []
    for low, high in zip(edges[:-1], edges[1:], strict=True):
        mask = (score >= low) & (score < high)
        if not mask.any():
            continue
        table.append({
            "bin": f"{low:.1f}-{high:.1f}",
            "n": int(mask.sum()),
            "predicted": round(float(score[mask].mean()), 4),
            "observed": round(float(y_true[mask].mean()), 4),
        })
    return {"brier": round(brier, 4), "reliability": table}


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------
def build_logistic(seed: int) -> Any:
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler

    return Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(max_iter=3000, class_weight="balanced", random_state=seed)),
    ])


def build_forest(seed: int) -> Any:
    from sklearn.ensemble import RandomForestClassifier

    return RandomForestClassifier(
        n_estimators=400,
        max_depth=12,
        min_samples_leaf=5,
        class_weight="balanced_subsample",
        random_state=seed,
        n_jobs=-1,
    )


def build_hist_boost(seed: int) -> Any:
    """
    Histogram gradient boosting, the scikit-learn native boosting baseline.

    Deliberately shallow and strongly regularised. On 618 rows with five sessions
    the binding constraint is that the model has to transfer to a session it has
    never seen, and unconstrained depth buys nothing but memorisation.
    """
    from sklearn.ensemble import HistGradientBoostingClassifier

    return HistGradientBoostingClassifier(
        max_iter=300,
        learning_rate=0.06,
        max_leaf_nodes=15,
        min_samples_leaf=20,
        l2_regularization=1.0,
        class_weight="balanced",
        random_state=seed,
    )


def build_xgboost(seed: int) -> Any:
    """
    XGBoost with the same conservative shape as the other boosters.

    `scale_pos_weight` is left at 1 on purpose. Every metric reported here is
    ranking based, and the operating threshold is chosen from benign scores, so
    reweighting the positive class would move the decision boundary without
    changing ROC-AUC, PR-AUC or recall at a matched false-positive rate.
    """
    import xgboost as xgb

    return xgb.XGBClassifier(
        n_estimators=400,
        max_depth=3,
        learning_rate=0.06,
        subsample=0.9,
        colsample_bytree=0.9,
        min_child_weight=3,
        reg_lambda=2.0,
        gamma=0.0,
        objective="binary:logistic",
        eval_metric="logloss",
        tree_method="hist",
        n_jobs=2,
        random_state=seed,
    )


def model_registry(wanted: list[str]) -> dict[str, Any]:
    """
    Resolves the requested model names to builders.

    Optional families are reported as unavailable instead of aborting, because a
    runner without xgboost installed must still be able to reproduce the linear
    baseline it ships.
    """
    known: dict[str, Any] = {
        "logistic_regression": build_logistic,
        "random_forest": build_forest,
        "hist_gradient_boosting": build_hist_boost,
        "xgboost": build_xgboost,
    }
    resolved: dict[str, Any] = {}
    for name in wanted:
        if name not in known:
            raise ValueError(f"unknown model: {name} (known: {', '.join(known)})")
        if name == "xgboost":
            try:
                import xgboost  # noqa: F401
            except ImportError:
                print("xgboost not installed, skipping the xgboost family", file=sys.stderr)
                continue
        resolved[name] = known[name]
    return resolved



def fold_scaler_into_weights(pipeline: Any) -> tuple[list[float], float]:
    scaler = pipeline.named_steps["scaler"]
    clf = pipeline.named_steps["clf"]
    weights = clf.coef_[0]
    sigma = np.where(scaler.scale_ == 0, 1.0, scaler.scale_)
    coef = weights / sigma
    intercept = float(clf.intercept_[0] - np.sum(weights * scaler.mean_ / sigma))
    return [round(float(c), 10) for c in coef], round(intercept, 10)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Train and evaluate the Uncloak v2 detector.")
    parser.add_argument("--dataset", required=True, type=Path)
    parser.add_argument("--report", type=Path, default=None, help="dataset_report.json used for the FP denominator")
    parser.add_argument("--folds", type=int, default=5)
    parser.add_argument(
        "--models",
        nargs="+",
        default=["logistic_regression", "random_forest", "hist_gradient_boosting", "xgboost"],
        choices=["logistic_regression", "random_forest", "hist_gradient_boosting", "xgboost"],
        help="Model families to train and compare on identical folds",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--keep-host-context", action="store_true", help="Do not mask proc_signed/proc_path_class")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--out-json", type=Path, default=None)
    parser.add_argument("--out-onnx", type=Path, default=None)
    parser.add_argument("--metrics", type=Path, default=None)
    parser.add_argument("--oof", type=Path, default=None, help="Write out-of-fold predictions for cross-model comparison")
    parser.add_argument("--gates-profile", choices=("full", "pilot", "none"), default="full",
                        help="Which acceptance gate profile must pass before training")
    parser.add_argument("--allow-failed-gates", action="store_true",
                        help="Train anyway and record the failure in the model artefact")
    args = parser.parse_args(argv)

    verify_feature_contract()

    gate_status: dict[str, Any] = {"profile": args.gates_profile, "evaluated": False}
    if args.gates_profile != "none" and args.report and args.report.is_file():
        import gates as gates_mod

        report = json.loads(args.report.read_text(encoding="utf-8"))
        results = gates_mod.evaluate(report, gates_mod.PROFILES[args.gates_profile])
        failed = [name for name, ok, _ in results if not ok]
        gate_status = {
            "profile": args.gates_profile,
            "evaluated": True,
            "passed": not failed,
            "failed": failed,
            "detail": {name: detail for name, _, detail in results},
        }
        if failed and not args.allow_failed_gates:
            print(f"acceptance gates ({args.gates_profile}) failed: {', '.join(failed)}", file=sys.stderr)
            print("refusing to train. Pass --allow-failed-gates to produce a clearly marked pilot model.", file=sys.stderr)
            return 3
        if failed:
            print(f"WARNING: gates ({args.gates_profile}) failed: {', '.join(failed)}")
            print("training a pilot model that will be marked as ungated in its artefact")
    rows = load_matrix(args.dataset)

    labels = np.array([row["label"] for row in rows], dtype=np.int64)
    variant = "host_context" if args.keep_host_context else "cadence_only"
    print(f"rows={len(rows)} benign={int((labels == 0).sum())} c2={int((labels == 1).sum())} "
          f"prevalence={labels.mean():.4f} variant={variant}")

    benign_host_days = 0.0
    if args.report and args.report.is_file():
        benign_host_days = float(json.loads(args.report.read_text(encoding="utf-8")).get("benign_host_days", 0.0))
    if benign_host_days <= 0:
        # Conservative fallback: one day per benign host present in the matrix.
        benign_host_days = float(len({r["host_id"] for r in rows if r["label"] == 0}))

    group_count = len({row["session_id"] for row in rows})
    if group_count < 2:
        print(
            "at least two distinct sessions are required for grouped cross-validation, "
            f"found {group_count}",
            file=sys.stderr,
        )
        return 2
    # A grouped fold cannot outnumber its groups, and a fold must keep every class
    # present or its metrics are undefined. The cap therefore comes from the rarest
    # class as well as from the session count.
    effective_folds = feasible_stratified_folds(rows, args.folds, "session_id", "label")
    if effective_folds != args.folds:
        print(
            f"requested {args.folds} folds, using {effective_folds}: "
            f"{group_count} sessions and a class present in only "
            f"{min(class_group_coverage(rows, 'session_id', 'label').values())} of them"
        )

    coverage = class_group_coverage(rows, "session_id", "label")
    evaluation_warning: Optional[str] = None
    thin = [str(cls) for cls, count in sorted(coverage.items()) if count < 2]
    if thin:
        evaluation_warning = (
            "classes " + ", ".join(thin) + " appear in fewer than two sessions, so a fold cannot "
            "hold both classes in train and test and cross-session ROC-AUC or false positives per "
            "host-day are not estimable from this corpus"
        )
        print(f"WARNING: {evaluation_warning}")

    folds = stratified_group_kfold(rows, n_splits=effective_folds, group_field="session_id")
    assert_no_group_leakage(rows, folds, group_field="session_id")
    print("grouped folds by session_id: no leakage")

    for index, (train_idx, test_idx) in enumerate(folds):
        train_balance = class_balance(rows, train_idx)
        test_balance = class_balance(rows, test_idx)
        print(f"  fold {index}: train {train_balance}  test {test_balance}")

    if args.dry_run:
        print("dry run complete: dataset, splits and leakage checks are valid")
        return 0

    try:
        import sklearn  # noqa: F401
    except ImportError:
        print("scikit-learn is required for training: pip install scikit-learn scipy", file=sys.stderr)
        return 2

    x_all = build_features(rows, mask_host_context=not args.keep_host_context)
    metrics: dict[str, Any] = {
        "rows": len(rows),
        "variant": variant,
        "prevalence": round(float(labels.mean()), 4),
        "benign_host_days": round(benign_host_days, 3),
        "gates": gate_status,
        "evaluation_warning": evaluation_warning,
        "class_group_coverage": {str(k): v for k, v in sorted(coverage.items())},
        "folds": {},
        "models": {},
    }

    builders = model_registry(args.models)
    print(f"model families: {', '.join(builders)}")
    fold_predictions: dict[str, list[np.ndarray]] = {name: [] for name in builders}
    fold_indices: dict[str, list[list[int]]] = {name: [] for name in builders}

    for index, (train_idx, test_idx) in enumerate(folds):
        x_train, x_test = x_all[train_idx], x_all[test_idx]
        y_train, y_test = labels[train_idx], labels[test_idx]
        if len(np.unique(y_train)) < 2:
            print(f"  fold {index}: single-class training fold, skipped")
            metrics["folds"][f"skipped:{index}"] = {"reason": "single_class_training_fold"}
            continue
        for name, builder in builders.items():
            model = builder(args.seed).fit(x_train, y_train)
            score = model.predict_proba(x_test)[:, 1]
            fold_predictions[name].append(score)
            fold_indices[name].append(test_idx)
            # The helpers index by dataset row id, so fold-local scores are
            # scattered onto the full row space before they are passed in.
            fold_scores = np.full(len(rows), -1.0)
            fold_scores[test_idx] = score
            metrics["folds"][f"{name}:{index}"] = {
                "roc_auc": finite_or_none(roc_auc(y_test, score)),
                "pr_auc": finite_or_none(pr_auc(y_test, score)),
                "brier": round(float(np.mean((score - y_test) ** 2)), 4),
                "recall_at_fp_budget": recall_at_fp_budget(rows, test_idx, fold_scores, benign_host_days),
            }

    for name in fold_predictions:
        if not fold_predictions[name]:
            continue
        score = np.concatenate(fold_predictions[name])
        index = np.concatenate([np.array(idx) for idx in fold_indices[name]])
        # Fold scores are concatenated in fold order, not in dataset row order, so
        # they are scattered back onto row indices before any helper that indexes
        # by row id. Uncovered rows stay below every threshold and can never be
        # counted as an alert.
        score_by_row = np.full(len(rows), -1.0)
        score_by_row[index] = score
        y_true = labels[index]
        fp_table = recall_at_fp_budget(rows, index.tolist(), score_by_row, benign_host_days)
        # Report per-family recall at the operating point a SOC would actually
        # run: one false positive per host per day.
        operating = (fp_table.get("1") or {}).get("threshold") or 0.70
        metrics["models"][name] = {
            "roc_auc": finite_or_none(roc_auc(y_true, score)),
            "pr_auc": finite_or_none(pr_auc(y_true, score)),
            "prevalence": round(float(y_true.mean()), 4),
            "operating_threshold": operating,
            "recall_at_fp_budget": fp_table,
            "recall_by_family": per_group_recall(rows, index.tolist(), score_by_row, operating, "family"),
            "recall_by_framework": per_group_recall(rows, index.tolist(), score_by_row, operating, "framework"),
            "calibration": calibration(y_true, score),
        }

    # Final models on the full matrix, exported in the runtime formats.
    if args.out_json:
        linear = build_logistic(args.seed).fit(x_all, labels)
        coef, intercept = fold_scaler_into_weights(linear)
        payload = {
            "model_version": "c2_model_v2",
            "model_type": "logistic_regression",
            "schema": "UncloakFeatureSchemaV1",
            "feature_names": list(FEATURE_NAMES_V1),
            "transforms": dict.fromkeys(LOG1P_FEATURES, "log1p"),
            "coef": coef,
            "intercept": intercept,
            "scaler_folded": True,
            "alert_threshold": 0.70,
            "variant": variant,
            "gates": gate_status,
            "training": {
                "rows": len(rows),
                "n_c2": int((labels == 1).sum()),
                "n_benign": int((labels == 0).sum()),
                "prevalence": round(float(labels.mean()), 4),
                "benign_host_days": round(benign_host_days, 3),
                "sessions": len({r["session_id"] for r in rows}),
                "hosts": sorted({r["host_id"] for r in rows}),
            },
            "metrics": metrics["models"].get("logistic_regression", {}),
        }
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"JSON weights written: {args.out_json}")

    if args.out_onnx:
        try:
            from skl2onnx import to_onnx

            forest = build_forest(args.seed).fit(x_all, labels)
            sample = np.zeros((1, len(FEATURE_NAMES_V1)), dtype=np.float32)
            onx = to_onnx(forest, sample.astype(np.float32), options={id(forest): {"zipmap": False}}, target_opset=17)
            meta = {
                "model_version": "c2_model_v2",
                "feature_names": json.dumps(list(FEATURE_NAMES_V1)),
                "transforms": json.dumps(dict.fromkeys(LOG1P_FEATURES, "log1p")),
                "variant": variant,
                "alert_threshold": "0.70",
            }
            for key, value in meta.items():
                entry = onx.metadata_props.add()
                entry.key, entry.value = key, value
            args.out_onnx.parent.mkdir(parents=True, exist_ok=True)
            args.out_onnx.write_bytes(onx.SerializeToString())
            print(f"ONNX model written: {args.out_onnx}")
        except ImportError:
            print("skl2onnx not installed: ONNX export skipped (JSON still written)", file=sys.stderr)

    if args.metrics:
        args.metrics.parent.mkdir(parents=True, exist_ok=True)
        args.metrics.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
        print(f"metrics written: {args.metrics}")

    if args.oof:
        # Out-of-fold scores only. A row never carries a score from a model that
        # saw it, which is the only way to compare this detector against another
        # one on identical rows.
        args.oof.parent.mkdir(parents=True, exist_ok=True)
        with args.oof.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["row_index", "session_id", "host_id", "label", "family", "framework", "model", "score"])
            for name, scores in fold_predictions.items():
                if not scores:
                    continue
                score = np.concatenate(scores)
                index = np.concatenate([np.array(idx) for idx in fold_indices[name]])
                for position, row_index in enumerate(index.tolist()):
                    row = rows[row_index]
                    writer.writerow([
                        row_index,
                        row.get("session_id", ""),
                        row.get("host_id", ""),
                        row["label"],
                        row.get("family", ""),
                        row.get("framework", ""),
                        name,
                        round(float(score[position]), 6),
                    ])
        print(f"out-of-fold predictions written: {args.oof}")

    print(json.dumps(metrics["models"], indent=2)[:4000])
    return 0


if __name__ == "__main__":
    sys.exit(main())
