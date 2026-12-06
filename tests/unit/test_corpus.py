"""
Unit tests validating the integrity and Feature Schema v1 alignment of
data/samples/uncloak_master_dataset_v1.csv.
"""

from __future__ import annotations

import csv
import math
import pathlib
import statistics

from uncloak.detection.model import FEATURE_NAMES_V1

DATASET_PATH = (
    pathlib.Path(__file__).resolve().parents[2]
    / "data"
    / "samples"
    / "uncloak_master_dataset_v1.csv"
)


def test_master_corpus_schema_and_integrity() -> None:
    """Verifies header alignment, finite values, class balance, and feature variance."""
    assert DATASET_PATH.exists(), f"Master dataset missing: {DATASET_PATH}"

    with DATASET_PATH.open("r", encoding="utf-8", newline="") as f:
        rows = list(csv.reader(f))

    assert len(rows) > 500, f"Expected >500 dataset rows, got {len(rows) - 1}"
    header = rows[0]
    expected_prefix = list(FEATURE_NAMES_V1) + ["label"]
    assert header[: len(expected_prefix)] == expected_prefix, (
        f"Header mismatch: {header[:len(expected_prefix)]} != {expected_prefix}"
    )

    data_rows = rows[1:]
    labels = {r[12] for r in data_rows}
    assert labels == {"0", "1"}, f"Expected both classes 0 and 1, got {labels}"

    for col_idx, col_name in enumerate(FEATURE_NAMES_V1):
        vals = [float(r[col_idx]) for r in data_rows]
        assert all(math.isfinite(v) for v in vals), f"Non-finite value in {col_name}"
        assert statistics.pstdev(vals) > 0.0, f"Zero variance in {col_name}"
