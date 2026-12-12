"""
Shared helpers for the Uncloak dataset collection toolkit.

This module keeps the toolkit decoupled from the application package while
guaranteeing that feature mathematics is computed by exactly one implementation.
All statistics and the JA4 parser are imported from ``uncloak.capture`` so the
dataset can never drift from the endpoint agent.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = PROJECT_ROOT / "src"

# Feature Schema v1 contract, frozen. Duplicated here only as a documentation
# constant, the authoritative list lives in uncloak.core.models.FlowFeaturesV1.
FEATURE_NAMES_V1: tuple[str, ...] = (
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
)

# Columns written to the training matrix besides the 12 contract features.
METADATA_COLUMNS: tuple[str, ...] = (
    "label",
    "session_id",
    "host_id",
    "os_family",
    "persona",
    "family",
    "framework",
    "flow_key",
    "proc_name",
    "remote_ip",
    "remote_port",
    "sni",
    "window_start",
)


def ensure_src_on_path() -> None:
    """Prepends the project ``src`` directory so ``uncloak`` imports resolve."""
    src = str(SRC_DIR)
    if src not in sys.path:
        sys.path.insert(0, src)


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path: Path, payload: dict[str, Any]) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return target


def human_bytes(value: int) -> str:
    size = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0:
            return f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size:.1f} PB"
