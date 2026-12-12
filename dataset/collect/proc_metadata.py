"""
Turns the guest signature export into the ``--proc-metadata`` map.

The guest only reports what Windows knows: the image path and the Authenticode
status. The path tier is computed here by ``uncloak.attribution.identity``, which is
the exact function the endpoint agent runs. Duplicating that table in PowerShell
would let the dataset and the runtime disagree about what tier a binary belongs to,
and every disagreement becomes a silent label error.

Input CSV columns (produced by ``capture_win.ps1``):

    Image,SignatureStatus
    C:\\Windows\\System32\\svchost.exe,Valid
    C:\\Users\\bob\\AppData\\Roaming\\update.exe,NotSigned

Usage:

    python dataset/collect/proc_metadata.py \\
        --images captures/benign/B1/images.csv \\
        --out captures/benign/B1/proc_metadata.json
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from uncloak.attribution.identity import classify_path  # noqa: E402

VALID_STATUSES = {"Valid"}
UNKNOWN_STATUSES = {"", "UnknownError", "NotSupported"}


def is_signed(status: str) -> Optional[bool]:
    """Maps an Authenticode status to a tri-state, None meaning genuinely unknown."""
    cleaned = status.strip()
    if cleaned in VALID_STATUSES:
        return True
    if cleaned in UNKNOWN_STATUSES:
        return None
    return False


def build_map(rows: list[dict[str, str]]) -> dict[str, dict[str, object]]:
    entries: dict[str, dict[str, object]] = {}
    for row in rows:
        image = (row.get("Image") or "").strip().replace("\\", "/")
        if not image:
            continue
        signed = is_signed(row.get("SignatureStatus") or "")
        key = image.lower()
        previous = entries.get(key)
        # A binary signed and unsigned in the same capture means the image was
        # replaced mid-session. Keep the suspicious answer.
        if previous is not None and previous["signed"] is False:
            continue
        entries[key] = {
            "signed": bool(signed) if signed is not None else False,
            "known": signed is not None,
            "path_class": classify_path(image),
        }
    return entries


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Build the proc_metadata.json map from a guest signature export.")
    parser.add_argument("--images", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)

    if not args.images.is_file():
        print(f"images CSV not found: {args.images}", file=sys.stderr)
        return 2
    with open(args.images, newline="", encoding="utf-8", errors="replace") as fh:
        rows = list(csv.DictReader(fh))
    if not rows:
        print(f"images CSV is empty: {args.images}", file=sys.stderr)
        return 2

    mapping = build_map(rows)
    if not mapping:
        print("no usable image rows", file=sys.stderr)
        return 2

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(mapping, indent=2, sort_keys=True), encoding="utf-8")

    tiers: dict[int, int] = {}
    for value in mapping.values():
        tier = int(value["path_class"])
        tiers[tier] = tiers.get(tier, 0) + 1
    print(json.dumps({
        "out": str(args.out),
        "images": len(mapping),
        "signed": sum(1 for v in mapping.values() if v["signed"]),
        "unsigned": sum(1 for v in mapping.values() if not v["signed"]),
        "tier_counts": {str(k): v for k, v in sorted(tiers.items())},
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
