"""
Dataset assembly and validation for Uncloak.

Merges one or more derived window CSVs into the final training matrix, enforces
the Feature Schema v1 contract, rejects physically impossible windows, and writes
a machine-checkable report. Nothing is silently dropped: every rejection is
counted by reason so the numbers in the validation document can be reproduced.

Usage:

    python dataset/extract/derive_dataset.py \
        --windows dataset/work/windows_benign.csv \
        --windows dataset/work/windows_c2.csv \
        --windowing-report dataset/work/report_benign.json \
        --windowing-report dataset/work/report_c2.json \
        --out dataset/processed/uncloak_master_v2.csv \
        --report dataset/processed/dataset_report.json
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "dataset"))

from common import FEATURE_NAMES_V1, METADATA_COLUMNS  # noqa: E402

LOGGER = logging.getLogger("uncloak.dataset.derive")

OUTPUT_COLUMNS: tuple[str, ...] = (*FEATURE_NAMES_V1, *METADATA_COLUMNS)

REQUIRED_INPUT_COLUMNS: tuple[str, ...] = (
    "window_id",
    "session_id",
    "flow_key",
    "label",
    *FEATURE_NAMES_V1,
    "proc_known",
    "remote_ip",
    "remote_port",
    "sni",
)


def _float(row: dict[str, str], key: str) -> float:
    return float(row.get(key, "0") or 0.0)


def validate_row(row: dict[str, str], max_iat: float) -> Optional[str]:
    """Returns a rejection reason, or None when the window is physically plausible."""
    for name in FEATURE_NAMES_V1:
        try:
            value = float(row[name])
        except (TypeError, ValueError):
            return f"non_numeric:{name}"
        if not math.isfinite(value):
            return f"non_finite:{name}"
    try:
        label = int(float(row["label"]))
    except (TypeError, ValueError):
        return "bad_label"
    if label not in (0, 1):
        return "bad_label"
    if _float(row, "iat_median") > max_iat:
        return "impossible_iat"
    if _float(row, "iat_median") < 0:
        return "negative_iat"
    if _float(row, "n_bursts") < 2:
        return "too_few_bursts"
    if _float(row, "iat_mad_ratio") < 0 or _float(row, "iat_iqr_ratio") < 0:
        return "negative_dispersion"
    if _float(row, "conn_per_burst") < 0:
        return "negative_conn_ratio"
    return None


def summarize(rows: list[dict[str, Any]], reports: list[dict[str, Any]]) -> dict[str, Any]:
    by_label = Counter(int(r["label"]) for r in rows)
    by_family = Counter(str(r.get("family") or "unknown") for r in rows)
    by_family_c2 = Counter(str(r.get("family") or "unknown") for r in rows if int(r["label"]) == 1)
    by_framework = Counter(str(r.get("framework") or "n/a") for r in rows)
    by_host = Counter(str(r.get("host_id") or "unknown") for r in rows)
    by_session = Counter(str(r.get("session_id") or "unknown") for r in rows)
    per_class_hosts: dict[int, set[str]] = defaultdict(set)
    for row in rows:
        per_class_hosts[int(row["label"])].add(str(row.get("host_id") or "unknown"))

    eiw = {0: 0.0, 1: 0.0}
    host_days = 0.0
    for report in reports:
        for key, value in (report.get("effective_independent_windows") or {}).items():
            eiw[int(key)] = eiw.get(int(key), 0.0) + float(value)
        host_days += float(report.get("benign_host_days", 0.0) or 0.0)

    total = len(rows)
    return {
        "rows_total": total,
        "rows_benign": by_label.get(0, 0),
        "rows_c2": by_label.get(1, 0),
        "benign_share": round(by_label.get(0, 0) / total, 4) if total else 0.0,
        "effective_independent_windows": {str(k): round(v, 2) for k, v in sorted(eiw.items())},
        "benign_host_days": round(host_days, 3),
        "hosts": sorted(by_host),
        "per_class_hosts": {str(k): sorted(v) for k, v in per_class_hosts.items()},
        "sessions": len(by_session),
        "families": dict(sorted(by_family.items())),
        "c2_families": dict(sorted(by_family_c2.items())),
        "frameworks": dict(sorted(by_framework.items())),
        "rows_per_host": dict(sorted(by_host.items())),
        "rows_per_session_top": by_session.most_common(20),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Assemble and validate the Uncloak training matrix.")
    parser.add_argument("--windows", action="append", required=True, type=Path, help="Derived window CSV, repeatable")
    parser.add_argument("--windowing-report", action="append", default=[], type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--max-iat", type=float, default=3600.0, help="Reject windows above this median IAT, seconds")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    for path in args.windows:
        if not path.is_file():
            LOGGER.error("Window CSV not found: %s", path)
            return 2

    # Inject the rejection threshold into the loader without mutating inputs.
    rows: list[dict[str, Any]] = []
    rejects: Counter[str] = Counter()
    seen: set[str] = set()
    for path in args.windows:
        with open(path, newline="", encoding="utf-8") as fh:
            reader = csv.DictReader(fh)
            missing = [c for c in REQUIRED_INPUT_COLUMNS if c not in (reader.fieldnames or [])]
            if missing:
                LOGGER.error("%s is missing columns: %s", path, missing)
                return 2
            for raw in reader:
                window_id = str(raw.get("window_id", ""))
                if not window_id:
                    rejects["missing_window_id"] += 1
                    continue
                if window_id in seen:
                    rejects["duplicate_window_id"] += 1
                    continue
                reason = validate_row(raw, max_iat=args.max_iat)
                if reason:
                    rejects[reason] += 1
                    continue
                seen.add(window_id)
                record: dict[str, Any] = {name: float(raw[name]) for name in FEATURE_NAMES_V1}
                record["n_bursts"] = int(float(raw["n_bursts"]))
                for name in ("raw_ip_flag", "proc_signed", "proc_path_class"):
                    record[name] = int(round(float(raw[name])))
                record["label"] = int(float(raw["label"]))
                for name in METADATA_COLUMNS:
                    if name in FEATURE_NAMES_V1 or name == "label":
                        continue
                    record[name] = raw.get(name, "")
                record["window_start"] = float(raw.get("window_start", 0) or 0.0)
                record["remote_port"] = int(float(raw.get("remote_port", 0) or 0))
                rows.append(record)

    if not rows:
        LOGGER.error("No usable windows after validation")
        return 2

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=OUTPUT_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)

    reports: list[dict[str, Any]] = []
    for path in args.windowing_report:
        if path.is_file():
            reports.append(json.loads(path.read_text(encoding="utf-8")))

    summary = summarize(rows, reports)
    summary["rejections"] = dict(sorted(rejects.items()))
    summary["inputs"] = [str(p) for p in args.windows]
    summary["max_iat_s"] = args.max_iat
    summary["output"] = str(args.out)

    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
