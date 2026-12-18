"""
Unit tests for the safe ML training pipeline (Pole 3 / Issue #2):
  1. Feature Schema v1 dataset loading and validation
  2. GroupKFold splits never leak a source_id between train and test
  3. StandardScaler folding into exported JSON weights is exact
  4. End-to-end CLI run writes JSON + ONNX and prints the required metrics
  5. C2Predictor loads .json and .onnx weights (with JSON fallback) and explains alerts
  6. Zero pickle / joblib in the detection package and in shipped model files
"""

from __future__ import annotations

import importlib.util
_HAS_SKLEARN = importlib.util.find_spec("sklearn") is not None

import contextlib
import csv
import io
import json
import math
import os
import random
import tempfile
from pathlib import Path

import numpy as np

from uncloak.core.models import FlowFeaturesV1
from uncloak.detection import model as model_mod
from uncloak.detection.model import FEATURE_NAMES_V1, C2Predictor
from uncloak.detection.train import (
    build_linear_model,
    fold_scaler_into_weights,
    load_dataset,
    make_splits,
    transform_features,
)
from uncloak.detection.train import (
    main as train_main,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
MASTER_CSV = PROJECT_ROOT / "data" / "samples" / "uncloak_master_dataset_v1.csv"
SHIPPED_JSON = PROJECT_ROOT / "data" / "samples" / "c2_model_v1.json"
SHIPPED_ONNX = PROJECT_ROOT / "data" / "samples" / "c2_model_v1.onnx"

C2_BEACON = FlowFeaturesV1(
    n_bursts=14,
    iat_median=8.4,
    iat_mad_ratio=0.082,
    iat_iqr_ratio=0.120,
    iat_bowley_skew=0.03,
    size_out_median=512.0,
    size_in_median=1280.0,
    size_mad_ratio=0.02,
    conn_per_burst=0.07,
    raw_ip_flag=1,
    proc_signed=0,
    proc_path_class=1,
)


def _onnxruntime_available() -> bool:
    try:
        import onnxruntime  # noqa: F401
    except ImportError:
        return False
    return True


def _write_synthetic_csv(path: Path, n_groups: int = 12, rows_per_group: int = 15, with_groups: bool = True) -> None:
    """Small, separable Feature Schema v1 dataset: half the groups are C2, half benign."""
    rng = random.Random(7)
    header = [*FEATURE_NAMES_V1, "label"] + (["source_id", "proc_name", "remote_ip", "remote_port"] if with_groups else [])
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        for g in range(n_groups):
            c2 = g % 2 == 0
            for i in range(rows_per_group):
                row = [
                    rng.randint(10, 20),
                    rng.uniform(5, 15) if c2 else rng.uniform(0.3, 30),
                    rng.uniform(0.02, 0.15) if c2 else rng.uniform(0.4, 0.9),
                    rng.uniform(0.05, 0.25) if c2 else rng.uniform(0.8, 3.0),
                    rng.uniform(-0.2, 0.2) if c2 else rng.uniform(0.3, 1.0),
                    rng.uniform(200, 600),
                    rng.uniform(500, 3000),
                    rng.uniform(0.0, 0.1) if c2 else rng.uniform(0.3, 0.9),
                    rng.uniform(0.05, 1.0),
                    1 if c2 else rng.randint(0, 1),
                    0 if c2 else 1,
                    rng.choice([1, 2]) if c2 else 0,
                    1 if c2 else 0,
                ]
                if with_groups:
                    row += [f"src-{g}", "proc.exe", f"10.0.{g}.{i}", 443]
                w.writerow(row)


def test_master_dataset_loads_with_groups() -> None:
    ds = load_dataset(MASTER_CSV)
    assert ds.X.shape == (ds.n_rows, 12)
    assert ds.n_rows >= 2500
    assert ds.groups is not None
    assert len(np.unique(ds.groups)) >= 40
    assert set(np.unique(ds.y)) == {0, 1}
    assert len(ds.sha256) == 64


def test_group_kfold_never_leaks_source_id() -> None:
    if not _HAS_SKLEARN:
        return
    ds = load_dataset(MASTER_CSV)
    scheme, splits = make_splits(ds, n_splits=5, seed=42)
    assert scheme.startswith("GroupKFold(n_splits=5")
    assert len(splits) == 5
    for train_idx, test_idx in splits:
        assert not set(ds.groups[train_idx]) & set(ds.groups[test_idx])


def test_stratified_fallback_without_source_id() -> None:
    if not _HAS_SKLEARN:
        return
    with tempfile.TemporaryDirectory() as tmp:
        csv_path = Path(tmp) / "no_groups.csv"
        _write_synthetic_csv(csv_path, with_groups=False)
        ds = load_dataset(csv_path)
        assert ds.groups is None
        scheme, splits = make_splits(ds, n_splits=5, seed=1)
        assert scheme.startswith("StratifiedKFold")
        assert len(splits) == 5


def test_scaler_folding_matches_pipeline() -> None:
    if not _HAS_SKLEARN:
        return
    ds = load_dataset(MASTER_CSV)
    xt = transform_features(ds.X)
    pipe = build_linear_model(seed=0).fit(xt, ds.y)
    coef, intercept = fold_scaler_into_weights(pipe)
    z = xt @ np.array(coef) + intercept
    folded = 1.0 / (1.0 + np.exp(-z))
    assert np.allclose(folded, pipe.predict_proba(xt)[:, 1], atol=1e-6)


def test_train_cli_writes_json_and_onnx_and_prints_metrics() -> None:
    if not _HAS_SKLEARN:
        return
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        csv_path = tmp_path / "train.csv"
        out_json = tmp_path / "c2_model_v1.json"
        _write_synthetic_csv(csv_path)

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = train_main(["--input", str(csv_path), "--output", str(out_json), "--folds", "5"])
        out = buf.getvalue()
        assert rc == 0
        for token in ("GroupKFold(n_splits=5", "PR-AUC", "ROC-AUC", "Precision", "Recall", "FP/host/day"):
            assert token in out, token

        weights = json.loads(out_json.read_text(encoding="utf-8"))
        assert weights["feature_names"] == FEATURE_NAMES_V1
        assert len(weights["coef"]) == 12
        assert math.isfinite(weights["intercept"])
        assert weights["scaler_folded"] is True
        assert weights["class_weight"] == "balanced"
        assert set(weights["cv_metrics"]) == {"logistic_regression", "random_forest"}

        json_pred = C2Predictor(out_json)
        assert json_pred.backend == "json"
        assert json_pred.predict_v1(C2_BEACON, host_context_known=True)["threat_score"] >= 0.70

        out_onnx = out_json.with_suffix(".onnx")
        if out_onnx.exists() and _onnxruntime_available():
            onnx_pred = C2Predictor(out_onnx)
            assert onnx_pred.backend == "onnx"
            assert 0.0 <= onnx_pred.predict_v1(C2_BEACON)["threat_score"] <= 1.0


def test_shipped_models_load_and_explain() -> None:
    assert SHIPPED_JSON.exists(), "data/samples/c2_model_v1.json must be committed"
    assert SHIPPED_ONNX.exists(), "data/samples/c2_model_v1.onnx must be committed"

    paths = [SHIPPED_JSON] + ([SHIPPED_ONNX] if _onnxruntime_available() else [])
    for path in paths:
        predictor = C2Predictor(path)
        assert predictor.backend == path.suffix.lstrip(".")
        res = predictor.predict_v1(C2_BEACON)
        assert 0.0 <= res["threat_score"] <= 1.0
        top3 = predictor.explain_prediction(C2_BEACON)
        assert len(top3) == 3
        assert all(name in FEATURE_NAMES_V1 and isinstance(value, float) for name, value in top3)
        assert [v for _, v in top3] == sorted((v for _, v in top3), reverse=True)
        if res["threat_score"] >= 0.70:
            assert res["top_contributors"] == top3


def test_onnx_path_falls_back_to_json_sibling() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        broken_onnx = Path(tmp) / "c2_model_v1.onnx"
        broken_onnx.write_bytes(b"not an onnx model")
        (Path(tmp) / "c2_model_v1.json").write_text(SHIPPED_JSON.read_text(encoding="utf-8"), encoding="utf-8")
        predictor = C2Predictor(broken_onnx)
        assert predictor.backend == "json"


def test_linear_explanation_is_exact_contribution() -> None:
    predictor = C2Predictor(SHIPPED_JSON)
    f = model_mod._to_feature_dict(C2_BEACON)
    x = predictor._transform(np.array([[f[n] for n in FEATURE_NAMES_V1]]))[0]
    base = predictor._transform(np.array([[predictor.baseline_raw[n] for n in FEATURE_NAMES_V1]]))[0]
    expected = np.array(predictor.weights["coef"]) * (x - base)
    for name, value in predictor.explain_prediction(C2_BEACON):
        assert abs(value - round(float(expected[FEATURE_NAMES_V1.index(name)]), 4)) < 1e-6


def test_module_level_explain_prediction() -> None:
    top3 = model_mod.explain_prediction(C2_BEACON)
    assert len(top3) == 3
    assert top3[0][0] in FEATURE_NAMES_V1


def test_env_variable_selects_model() -> None:
    old = os.environ.get(model_mod.MODEL_PATH_ENV)
    os.environ[model_mod.MODEL_PATH_ENV] = str(SHIPPED_JSON)
    try:
        assert C2Predictor().backend == "json"
    finally:
        if old is None:
            os.environ.pop(model_mod.MODEL_PATH_ENV, None)
        else:
            os.environ[model_mod.MODEL_PATH_ENV] = old


def test_zero_pickle_or_joblib() -> None:
    detection_dir = PROJECT_ROOT / "src" / "uncloak" / "detection"
    for py in detection_dir.glob("*.py"):
        text = py.read_text(encoding="utf-8")
        for banned in ("import pickle", "import joblib", "from joblib", "from pickle", "shell=True"):
            assert banned not in text, f"{banned!r} found in {py.name}"
    samples = PROJECT_ROOT / "data" / "samples"
    assert not list(samples.glob("*.pkl"))
    assert not list(samples.glob("*.joblib"))


def test_host_context_features_are_neutralized_by_default() -> None:
    """proc_signed / proc_path_class are a dataset shortcut (offline PCAP rows) and must not drive the score."""
    weights = json.loads(SHIPPED_JSON.read_text(encoding="utf-8"))
    assert weights["excluded_features"] == ["proc_signed", "proc_path_class"]
    for name in weights["excluded_features"]:
        assert weights["coef"][FEATURE_NAMES_V1.index(name)] == 0.0

    from dataclasses import replace

    no_context = replace(C2_BEACON, proc_signed=0, proc_path_class=3)
    signed_system = replace(C2_BEACON, proc_signed=1, proc_path_class=0)
    paths = [SHIPPED_JSON] + ([SHIPPED_ONNX] if _onnxruntime_available() else [])
    for path in paths:
        predictor = C2Predictor(path)
        a = predictor.predict_v1(no_context)["threat_score"]
        b = predictor.predict_v1(signed_system)["threat_score"]
        assert abs(a - b) < 1e-6, path.name


def test_bundled_combined_xgboost_runtime_contract() -> None:
    """Default predictor must load the bundled 400-tree combined XGBoost JSON model."""
    predictor = C2Predictor()
    assert predictor.backend == "json"
    assert predictor.model_path.name == "c2_model_v2.json"
    assert predictor.metadata.get("model_type") == "xgboost_json"
    assert predictor._tree_model is not None
    assert len(predictor._tree_model["trees"]) == 400
    assert predictor.thresholds["high"] <= predictor.thresholds["critical"] < 1.0
    result = predictor.predict_v1(C2_BEACON)
    assert result["is_c2"] is True
    assert result["confidence_level"] == "CRITICAL"
    assert result["threat_score"] >= predictor.thresholds["critical"]
    assert len(predictor.explain_prediction(C2_BEACON)) == 3
