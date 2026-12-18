"""
C2 Classification & Explainability Engine for Uncloak (Feature Schema v1).
Evaluates frozen 12-feature FlowFeaturesV1 vectors using, in order of preference:

  1. the bundled safe JSON XGBoost tree model (``c2_model_v2.json``) trained on
     the combined legacy and Windows 11 hard-pilot corpus,
  2. an optional ONNX model or legacy safe JSON linear weights (compatibility),
  3. the calibrated v1 statistical heuristics (no model file available).

Model files are never unpickled. ``explain_prediction`` returns the top-3 features
pushing a flow towards the C2 verdict.
"""

from __future__ import annotations

import json
import logging
import math
import os
from dataclasses import asdict
from pathlib import Path
from typing import Any, Optional, Union

import numpy as np

from uncloak.core.models import FlowFeaturesV1

logger = logging.getLogger("uncloak.detection")

FEATURE_NAMES_V1 = [
    "n_bursts",
    "iat_median",
    "iat_mad_ratio",
    "iat_iqr_ratio",
    "iat_bowley_skew",
    "size_out_median",
    "size_in_median",
    "size_mad_ratio",
    "conn_per_burst",
    "raw_ip_flag",
    "proc_signed",
    "proc_path_class",
]

# Legacy alias preserved for backward compatibility
FEATURE_NAMES = FEATURE_NAMES_V1

# Heavy-tailed features compressed with log1p before ML scoring (shared with train.py)
LOG1P_FEATURES = [
    "n_bursts",
    "iat_median",
    "iat_iqr_ratio",
    "size_out_median",
    "size_in_median",
    "conn_per_burst",
]

# Threat score from which an alert is "high risk" and gets top-3 explanations in the SOC UI
HIGH_RISK_THRESHOLD = 0.70

# Environment variable that points the runtime at a trained model (.onnx or .json)
MODEL_PATH_ENV = "UNCLOAK_MODEL_PATH"

# Typical benign window (raw units) used as occlusion baseline when no model baseline exists
DEFAULT_BENIGN_BASELINE: dict[str, float] = {
    "n_bursts": 14.0,
    "iat_median": 6.0,
    "iat_mad_ratio": 0.65,
    "iat_iqr_ratio": 1.3,
    "iat_bowley_skew": 0.6,
    "size_out_median": 900.0,
    "size_in_median": 2400.0,
    "size_mad_ratio": 0.5,
    "conn_per_burst": 1.4,
    "raw_ip_flag": 0.0,
    "proc_signed": 1.0,
    "proc_path_class": 0.0,
}


def _to_feature_dict(features: Union[FlowFeaturesV1, dict[str, Any]]) -> dict[str, float]:
    """Normalizes a FlowFeaturesV1 dataclass or dictionary into float-valued Feature Schema v1 fields."""
    if isinstance(features, FlowFeaturesV1):
        raw = asdict(features)
        return {k: float(raw.get(k, 0.0) or 0.0) for k in FEATURE_NAMES_V1}

    # Support both Feature Schema v1 dicts and legacy dict keys gracefully
    if "iat_mad_ratio" in features:
        return {k: float(features.get(k, 0.0) or 0.0) for k in FEATURE_NAMES_V1}

    legacy_cv = float(features.get("delta_t_cv", 1.0))
    return {
        "n_bursts": float(features.get("n_bursts", 12)),
        "iat_median": float(features.get("delta_t_mean", 0.0)),
        "iat_mad_ratio": legacy_cv * 0.75,
        "iat_iqr_ratio": legacy_cv * 1.15,
        "iat_bowley_skew": 0.0,
        "size_out_median": float(features.get("burst_bytes_iqr", 512.0)),
        "size_in_median": 256.0,
        "size_mad_ratio": 0.05 if float(features.get("payload_packet_ratio", 0.0)) > 0.7 else 0.45,
        "conn_per_burst": 1.0,
        "raw_ip_flag": float(features.get("sni_asn_mismatch", 0.0)),
        "proc_signed": 1.0,
        "proc_path_class": 0.0,
    }


class C2Predictor:
    """Evaluates FlowFeaturesV1 vectors and generates calibrated threat scores & SOC explanations."""

    def __init__(self, model_path: Optional[Union[Path, str]] = None) -> None:
        if model_path is None:
            env_path = os.environ.get(MODEL_PATH_ENV, "").strip()
            if env_path:
                self.model_path = Path(env_path)
            else:
                self.model_path = Path(__file__).resolve().parent / "c2_model_v2.json"
        else:
            self.model_path = Path(model_path)

        self.model: Optional[Any] = None  # onnxruntime.InferenceSession when an ONNX model is loaded
        self.weights: Optional[dict[str, Any]] = None
        self._tree_model: Optional[dict[str, Any]] = None
        self.backend: str = "heuristic"
        self.transforms: dict[str, str] = {}
        self.excluded_features: set[str] = set()
        self.thresholds: dict[str, float] = {}
        self.baseline_raw: dict[str, float] = dict(DEFAULT_BENIGN_BASELINE)
        self.metadata: dict[str, Any] = {}
        self._onnx_input: str = ""
        self._load_model()

    # ------------------------------------------------------------------
    # Model loading (zero pickle)
    # ------------------------------------------------------------------
    def _load_model(self) -> None:
        """Loads ONNX (preferred) or safe JSON weights; falls back to the heuristic engine."""
        path = self.model_path
        suffix = path.suffix.lower()
        if suffix == ".onnx":
            if path.exists() and self._load_onnx(path):
                return
            json_sibling = path.with_suffix(".json")
            if json_sibling.exists() and self._load_json(json_sibling):
                logger.info("ONNX unavailable, using JSON fallback weights at %s", json_sibling)
                return
        elif suffix == ".json" and path.exists() and self._load_json(path):
            return

        logger.info("Operating with calibrated Feature Schema v1 statistical beacon engine.")

    def _load_json(self, path: Path) -> bool:
        try:
            with open(path, "r", encoding="utf-8") as f:
                weights = json.load(f)
            names = weights.get("feature_names", FEATURE_NAMES_V1)
            if list(names) != FEATURE_NAMES_V1:
                raise ValueError("feature_names do not match Feature Schema v1")
            model_type = str(weights.get("model_type", "logistic_regression"))
            if model_type == "xgboost_json":
                trees = weights.get("trees")
                if not isinstance(trees, list) or not trees:
                    raise ValueError("xgboost_json requires a non-empty trees list")
                for tree in trees:
                    if not isinstance(tree, dict) or "left" not in tree or "leaf" not in tree:
                        raise ValueError("malformed tree record in xgboost_json model")
                self._tree_model = {
                    "base_margin": float(weights.get("base_margin", 0.0)),
                    "trees": trees,
                }
            else:
                coef = weights.get("coef")
                if not isinstance(coef, list) or len(coef) != len(FEATURE_NAMES_V1):
                    raise ValueError("coef must be a list of 12 floats")
                self._tree_model = None
        except Exception as exc:
            logger.warning("Failed reading JSON weights at %s: %s", path, exc)
            return False
        self.weights = weights
        self.transforms = dict(weights.get("transforms", {}))
        excluded = weights.get("excluded_features") or []
        self.excluded_features = {str(name) for name in excluded} if isinstance(excluded, list) else set()
        raw_thresholds = weights.get("thresholds")
        self.thresholds = (
            {str(k): float(v) for k, v in raw_thresholds.items() if isinstance(v, (int, float))}
            if isinstance(raw_thresholds, dict)
            else {}
        )
        self._set_baseline(weights.get("baseline"))
        self.metadata = {k: v for k, v in weights.items() if k not in ("coef", "intercept", "baseline", "trees")}
        self.model = None
        self.backend = "json"
        self.model_path = path
        logger.info("Loaded C2 JSON model weights from %s (%s)", path, model_type)
        return True

    def _load_onnx(self, path: Path) -> bool:
        try:
            import onnxruntime as ort  # optional dependency
        except ImportError:
            logger.warning("onnxruntime not installed: cannot load %s", path)
            return False
        try:
            sess = ort.InferenceSession(str(path), providers=["CPUExecutionProvider"])
            meta = dict(sess.get_modelmeta().custom_metadata_map)
            names = json.loads(meta.get("feature_names", json.dumps(FEATURE_NAMES_V1)))
            if list(names) != FEATURE_NAMES_V1:
                raise ValueError("ONNX feature_names do not match Feature Schema v1")
        except Exception as exc:
            logger.warning("Failed loading ONNX model at %s: %s", path, exc)
            return False
        self.model = sess
        self._onnx_input = sess.get_inputs()[0].name
        self.transforms = json.loads(meta.get("transforms", "{}"))
        try:
            excluded = json.loads(meta.get("excluded_features", "[]"))
            self.excluded_features = {str(name) for name in excluded} if isinstance(excluded, list) else set()
        except (TypeError, ValueError):
            self.excluded_features = set()
        self.thresholds = {}
        self._tree_model = None
        self.weights = None
        self._set_baseline(json.loads(meta["baseline"]) if "baseline" in meta else None)
        self.metadata = meta
        self.backend = "onnx"
        self.model_path = path
        logger.info("Loaded C2 ONNX model from %s", path)
        return True

    def _set_baseline(self, baseline_transformed: Optional[list[float]]) -> None:
        """Stores the benign baseline in raw units (inverse of the training transforms)."""
        if not baseline_transformed or len(baseline_transformed) != len(FEATURE_NAMES_V1):
            return
        raw: dict[str, float] = {}
        for name, v in zip(FEATURE_NAMES_V1, baseline_transformed, strict=True):
            raw[name] = float(math.expm1(v)) if self.transforms.get(name) == "log1p" else float(v)
        self.baseline_raw = raw

    def _transform(self, matrix: np.ndarray) -> np.ndarray:
        """Applies training-time transforms, including excluded host-context masking."""
        out = np.array(matrix, dtype=np.float64, copy=True)
        for j, name in enumerate(FEATURE_NAMES_V1):
            if self.transforms.get(name) == "log1p":
                out[:, j] = np.log1p(np.clip(out[:, j], 0.0, None))
            if name in self.excluded_features:
                out[:, j] = 0.0
        return out

    def predict_v1(
        self,
        features: Union[FlowFeaturesV1, dict[str, Any]],
        host_context_known: bool = True,
    ) -> dict[str, Any]:
        """
        Scores a single FlowFeaturesV1 record (or normalized dictionary) and outputs
        a calibrated threat probability, verdict tier, MITRE hint, and explainable top reasons.
        """
        f = _to_feature_dict(features)
        vector = np.array([[f[name] for name in FEATURE_NAMES_V1]], dtype=np.float32)

        proba = self._score_matrix(vector, host_context_known=host_context_known)[0]

        critical_threshold = float(self.thresholds.get("critical", 0.88))
        high_threshold = float(self.thresholds.get("high", 0.75))
        evaluating_threshold = float(self.thresholds.get("evaluating", 0.48))
        if proba >= critical_threshold:
            level = "CRITICAL"
            is_c2 = True
        elif proba >= high_threshold:
            level = "HIGH"
            is_c2 = True
        elif proba >= evaluating_threshold:
            level = "EVALUATING"
            is_c2 = False
        else:
            level = "HEALTHY"
            is_c2 = False

        reasons, profile_hint, mitre_technique = self._explain_v1(f, proba, host_context_known)
        top_contributors = (
            self.explain_prediction(f, host_context_known=host_context_known)
            if proba >= HIGH_RISK_THRESHOLD
            else []
        )

        return {
            "threat_score": round(proba, 4),
            "is_c2": is_c2,
            "confidence_level": level,
            "c2_profile_hint": profile_hint,
            "mitre_technique": mitre_technique,
            "top_features": reasons,
            "top_contributors": top_contributors,
            "model_backend": self.backend,
            "feature_vector_v1": f,
        }

    def predict_flow(self, features: Union[FlowFeaturesV1, dict[str, Any]]) -> dict[str, Any]:
        """Unified prediction entrypoint supporting both FlowFeaturesV1 and feature dicts."""
        return self.predict_v1(features)

    # ------------------------------------------------------------------
    # Scoring backends
    # ------------------------------------------------------------------
    def _score_matrix(self, matrix: np.ndarray, host_context_known: bool = True) -> list[float]:
        """Scores N raw Feature Schema v1 rows with the active backend."""
        if self.backend == "onnx" and self.model is not None:
            try:
                return self._score_onnx(matrix)
            except Exception as exc:  # pragma: no cover - runtime safety net
                logger.warning("ONNX inference failed (%s); falling back", exc)
        if self._tree_model is not None:
            return self._score_xgboost_matrix(matrix)
        if self.weights is not None:
            return [self._score_from_json_weights(row) for row in matrix]
        return [
            self._calibrated_v1_score(dict(zip(FEATURE_NAMES_V1, map(float, row), strict=True)), host_context_known)
            for row in matrix
        ]

    def _score_xgboost_matrix(self, matrix: np.ndarray) -> list[float]:
        """Evaluates the exported XGBoost boosted trees in pure Python/NumPy."""
        assert self._tree_model is not None
        base_margin = float(self._tree_model["base_margin"])
        trees = self._tree_model["trees"]
        transformed = self._transform(matrix).astype(np.float32)
        probabilities: list[float] = []
        for row in transformed:
            values = [float(v) for v in row]
            margin = base_margin
            for tree in trees:
                left = tree["left"]
                right = tree["right"]
                features = tree["feature"]
                thresholds = tree["threshold"]
                leaves = tree["leaf"]
                default_left = tree["default_left"]
                node = 0
                while left[node] != -1:
                    value = values[features[node]]
                    if math.isnan(value):
                        node = left[node] if default_left[node] else right[node]
                    elif value < thresholds[node]:
                        node = left[node]
                    else:
                        node = right[node]
                margin += leaves[node]
            proba = 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, margin))))
            probabilities.append(min(0.999, max(0.001, proba)))
        return probabilities

    def _score_onnx(self, matrix: np.ndarray) -> list[float]:
        x = self._transform(matrix).astype(np.float32)
        outputs = self.model.run(None, {self._onnx_input: x})  # type: ignore[union-attr]
        probs = outputs[1] if len(outputs) > 1 else outputs[0]
        probs = np.asarray(probs)
        col = probs[:, 1] if probs.ndim == 2 and probs.shape[1] > 1 else probs.reshape(-1)
        return [min(0.995, max(0.001, float(p))) for p in col]

    def _linear_logit(self, vec: np.ndarray) -> float:
        coef = np.array(self.weights.get("coef", [0.0] * len(FEATURE_NAMES_V1)), dtype=np.float64)  # type: ignore[union-attr]
        intercept = float(self.weights.get("intercept", 0.0))  # type: ignore[union-attr]
        x = self._transform(np.asarray(vec, dtype=np.float64).reshape(1, -1))[0]
        return float(np.dot(x, coef) + intercept)

    def _score_from_json_weights(self, vec: np.ndarray) -> float:
        """Evaluates a linear/calibrated JSON weight vector safely without pickle."""
        if not self.weights:
            return 0.5
        z = self._linear_logit(vec)
        proba = 1.0 / (1.0 + math.exp(-max(-20.0, min(20.0, z))))
        return min(0.995, max(0.001, proba))

    # ------------------------------------------------------------------
    # Per-alert explainability
    # ------------------------------------------------------------------
    def explain_prediction(
        self,
        features: Union[FlowFeaturesV1, dict[str, Any]],
        top_k: int = 3,
        host_context_known: bool = True,
    ) -> list[tuple[str, float]]:
        """
        Returns the ``top_k`` features pushing this flow towards the C2 verdict,
        as ``(feature_name, contribution)`` sorted by decreasing contribution.

        * JSON linear model: exact contribution ``coef_i * (t(x_i) - baseline_i)`` in logit units.
        * ONNX / heuristic: two-sided occlusion against a benign baseline window
          (threat-score points gained because of feature ``i``).
        """
        f = _to_feature_dict(features)
        x = np.array([f[name] for name in FEATURE_NAMES_V1], dtype=np.float64)

        if self.backend == "json" and self.weights is not None and self._tree_model is None:
            coef = np.array(self.weights["coef"], dtype=np.float64)
            base = self._transform(np.array([[self.baseline_raw[n] for n in FEATURE_NAMES_V1]]))[0]
            contrib = coef * (self._transform(x.reshape(1, -1))[0] - base)
        else:
            # Two-sided occlusion (cheap Shapley approximation): average of the score lost when
            # feature i is reset to baseline and the score gained when only feature i is set
            # on the baseline. Robust to the threshold rules of the heuristic engine.
            base = np.array([self.baseline_raw[n] for n in FEATURE_NAMES_V1], dtype=np.float64)
            n = len(FEATURE_NAMES_V1)
            rows = np.empty((2 * n + 2, n), dtype=np.float64)
            rows[0], rows[1] = x, base
            for j in range(n):
                rows[2 + j] = x
                rows[2 + j, j] = base[j]
                rows[2 + n + j] = base
                rows[2 + n + j, j] = x[j]
            sc = np.array(self._score_matrix(rows, host_context_known=host_context_known))
            contrib = 0.5 * ((sc[0] - sc[2 : 2 + n]) + (sc[2 + n :] - sc[1]))

        order = np.argsort(-contrib, kind="stable")
        return [(FEATURE_NAMES_V1[j], round(float(contrib[j]), 4)) for j in order[:top_k]]

    def _calibrated_v1_score(self, f: dict[str, float], host_context_known: bool = True) -> float:
        """
        Calibrated statistical + behavioral beacon scoring model aligned with Module 12
        Feature Schema v1:
          - Timing periodicity: iat_mad_ratio, iat_iqr_ratio, iat_bowley_skew, iat_median
          - Payload invariance: size_mad_ratio, size_out_median
          - Connection geometry: conn_per_burst, raw_ip_flag
          - Endpoint attribution: proc_signed, proc_path_class
        """
        n_bursts = f["n_bursts"]
        iat_med = f["iat_median"]
        mad = f["iat_mad_ratio"]
        iqr = f["iat_iqr_ratio"]
        skew = abs(f["iat_bowley_skew"])
        size_mad = f["size_mad_ratio"]
        conn_burst = f["conn_per_burst"]
        raw_ip = int(f["raw_ip_flag"])
        proc_signed = int(f["proc_signed"])
        path_class = int(f["proc_path_class"])

        if n_bursts < 4 or iat_med < 0.4:
            return 0.012

        # 1. Core timing periodicity score (works for both live sensor and offline PCAP)
        score = 0.02
        if mad <= 0.10:
            score += 0.48
        elif mad <= 0.18:
            score += 0.36
        elif mad <= 0.28:
            score += 0.20
        elif mad >= 0.45:
            # High dispersion indicates organic human web browsing
            score -= 0.15

        if iqr <= 0.18:
            score += 0.16
        elif iqr <= 0.30:
            score += 0.09

        # Uniform / symmetric sleep jitter signature (e.g. Sliver/Cobalt jitter window)
        if mad <= 0.25 and skew <= 0.22:
            score += 0.08

        # 2. Fixed heartbeat size signature (low payload MAD ratio)
        if size_mad <= 0.08 and mad <= 0.28:
            score += 0.12
        elif size_mad <= 0.20 and mad <= 0.28:
            score += 0.06

        # 3. Direct raw IP egress without prior DNS resolution
        if raw_ip == 1:
            score += 0.16

        # 4. Persistent vs polling connection ratio boost for rhythmic beacons
        if mad <= 0.25 and iat_med >= 2.0:
            if conn_burst <= 0.15:
                score += 0.05  # Persistent mTLS / long-lived C2 channel
            elif conn_burst >= 0.85:
                score += 0.06  # Periodic short-lived HTTP(S) reconnection beacon

        # 5. Host process trust context (when live Win32/psutil attribution is available)
        if host_context_known:
            if proc_signed == 0:
                score += 0.14
            if path_class in (1, 2):  # AppData/Local or Temp/Downloads/Public
                score += 0.08
            elif path_class == 0 and proc_signed == 1 and raw_ip == 0 and mad <= 0.05:
                # Benign signed enterprise OS/vendor daemon check (e.g. containerd / windows update)
                if iat_med <= 11.0 and size_mad <= 0.05:
                    score = min(score, 0.35)
        else:
            # Offline PCAP mode has no process signature context; weight network cadence strongly
            if mad <= 0.15 and iqr <= 0.25:
                score += 0.12
            if raw_ip == 1 and mad <= 0.20:
                score += 0.05

        return min(0.992, max(0.002, round(score, 4)))

    def _explain_v1(
        self,
        f: dict[str, float],
        proba: float,
        host_context_known: bool,
    ) -> tuple[list[str], str, str]:
        """Builds human-readable SOC reasons, framework hint, and MITRE ATT&CK alignment."""
        reasons: list[str] = []
        mad = f["iat_mad_ratio"]
        iqr = f["iat_iqr_ratio"]
        skew = f["iat_bowley_skew"]
        size_mad = f["size_mad_ratio"]
        raw_ip = int(f["raw_ip_flag"])
        proc_signed = int(f["proc_signed"])
        path_class = int(f["proc_path_class"])
        iat_med = f["iat_median"]
        conn_burst = f["conn_per_burst"]

        if mad <= 0.15:
            reasons.append(f"Rigid Clockwork IAT Dispersion (MAD={mad:.3f}, Median={iat_med:.1f}s)")
        elif mad <= 0.28:
            reasons.append(f"Jitter-Bounded Periodic Sleep (MAD={mad:.3f}, IQR={iqr:.3f})")

        if abs(skew) <= 0.22 and mad <= 0.25:
            reasons.append(f"Symmetric Jitter Timer Profile (Bowley Skew={skew:+.2f})")

        if size_mad <= 0.12 and mad <= 0.28:
            reasons.append(f"Fixed C2 Heartbeat Payload Size (Size MAD={size_mad:.3f})")

        if raw_ip == 1:
            reasons.append("Direct IP Egress Without Prior DNS Lookup (raw_ip_flag=1)")

        if host_context_known and proc_signed == 0:
            reasons.append("Unsigned PE Binary Executed on Disk (WinVerifyTrust Fail)")

        if host_context_known and path_class in (1, 2):
            zone = "AppData/Local" if path_class == 1 else "Temp/Downloads/Public"
            reasons.append(f"High-Risk Userland Execution Path ({zone})")

        if proba < float(self.thresholds.get("high", 0.48)):
            return (
                ["Stochastic Human / Organic Traffic Dispersion" if mad > 0.30 else "Expected Vendor Baseline Cadence"],
                "Organic / Benign Traffic",
                "None (Allowlisted Baseline)",
            )

        # Determine C2 / Technique attribution hint (kept crisp for terminal tables & cards)
        if conn_burst <= 0.25 and raw_ip == 1:
            hint = "Sliver mTLS / Raw-IP C2"
            mitre = "T1071.001 (Web) / T1573.002"
        elif iat_med <= 5.5 and raw_ip == 1:
            hint = "East-West SMB Lateral Pivot"
            mitre = "T1021.002 (SMB) / T1071"
        elif conn_burst > 0.25:
            hint = "Cobalt Strike Malleable HTTPS"
            mitre = "T1071.001 (Web) / T1090.004"
        else:
            hint = "Periodic Encrypted C2 Tunnel"
            mitre = "T1071.001 (Web Protocols)"

        return reasons, hint, mitre


_DEFAULT_PREDICTOR: Optional[C2Predictor] = None


def explain_prediction(features: Union[FlowFeaturesV1, dict[str, Any]]) -> list[tuple[str, float]]:
    """Top-3 contributing features for one flow, using the default runtime predictor."""
    global _DEFAULT_PREDICTOR
    if _DEFAULT_PREDICTOR is None:
        _DEFAULT_PREDICTOR = C2Predictor()
    return _DEFAULT_PREDICTOR.explain_prediction(features)
