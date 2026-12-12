"""
Ingests one collected session into the shared burst store.

This is the only entrypoint an operator needs after a capture finishes. It reads
``session.json``, checks it against the manifest contract, builds the process
metadata map from ``images.csv``, and runs the offline extractor with every
argument taken from the manifest instead of retyped by hand.

Retyping arguments is how corpora acquire silent label errors: a copy-pasted
``--label 0`` on a C2 capture is invisible in the resulting CSV and only shows up
as a model that cannot separate the classes.

Usage:

    python dataset/collect/ingest_session.py \\
        --manifest captures/benign/B3/session.json \\
        --db dataset/work/bursts.db

    python dataset/collect/ingest_session.py \\
        --manifest captures/c2/C7/session.json \\
        --db dataset/work/bursts.db --strict-sha

Exit codes: 0 on success, 2 on an invalid manifest or missing input, 3 on write
failure, 4 on a SHA-256 mismatch under ``--strict-sha``.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "dataset"))
sys.path.insert(0, str(PROJECT_ROOT / "dataset" / "extract"))
sys.path.insert(0, str(PROJECT_ROOT / "dataset" / "collect"))

OS_FAMILIES = {"win10", "win11", "win-server-2022", "win-server-2025"}
PERSONAS = {"office", "developer", "sysadmin", "finance", "media", "kiosk", "mixed"}
FRAMEWORKS = {"sliver", "cobalt-strike", "mythic", "havoc", "custom"}
FAMILIES = {
    "rigid", "uniform_jitter", "anti_mad", "rotation", "chaff",
    "diurnal", "payload_mimicry", "random_sleep",
    "framework_default", "framework_malleable",
}

REQUIRED_KEYS = (
    "session_id", "label", "host_id", "os_family",
    "started_utc", "ended_utc", "pcap", "pcap_sha256", "collector",
)


class ManifestError(ValueError):
    """Raised when a manifest violates the collection contract."""


def validate_manifest(manifest: dict[str, Any]) -> None:
    """Checks the fields that either change the label or the feature semantics."""
    missing = [key for key in REQUIRED_KEYS if key not in manifest]
    if missing:
        raise ManifestError(f"manifest is missing required keys: {missing}")

    if not isinstance(manifest["label"], int) or manifest["label"] not in (0, 1):
        raise ManifestError("label must be the integer 0 or 1")
    if manifest["os_family"] not in OS_FAMILIES:
        raise ManifestError(f"os_family must be one of {sorted(OS_FAMILIES)}")
    if not str(manifest["session_id"]).strip():
        raise ManifestError("session_id must not be empty")
    if not str(manifest["host_id"]).strip():
        raise ManifestError("host_id must not be empty")
    if not isinstance(manifest["collector"], dict) or "tool" not in manifest["collector"]:
        raise ManifestError("collector must be an object with a tool field")

    digest = str(manifest["pcap_sha256"]).lower()
    if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise ManifestError("pcap_sha256 must be a 64 character lowercase hex digest")

    if manifest["label"] == 1:
        c2 = manifest.get("c2")
        if not isinstance(c2, dict):
            raise ManifestError("label 1 requires a c2 object")
        if c2.get("framework") not in FRAMEWORKS:
            raise ManifestError(f"c2.framework must be one of {sorted(FRAMEWORKS)}")
        if c2.get("family") not in FAMILIES:
            raise ManifestError(f"c2.family must be one of {sorted(FAMILIES)}")
        sleep = c2.get("sleep_base_s")
        if not isinstance(sleep, (int, float)) or sleep <= 0:
            raise ManifestError("c2.sleep_base_s must be a positive number")
    else:
        persona = manifest.get("persona", "mixed")
        if persona not in PERSONAS:
            raise ManifestError(f"persona must be one of {sorted(PERSONAS)}")


def parse_timestamp(value: str) -> float:
    """Parses an ISO 8601 UTC timestamp into epoch seconds, 0.0 on failure."""
    import calendar
    import time

    cleaned = str(value).strip().replace("Z", "").replace("T", " ")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return float(calendar.timegm(time.strptime(cleaned.split(".")[0], fmt)))
        except ValueError:
            continue
    return 0.0


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            block = handle.read(chunk)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def resolve_pcap(manifest: dict[str, Any], manifest_path: Path) -> Path:
    """
    Resolves the capture path.

    A manifest written on Windows records ``D:\\session\\capture.pcapng``. That is an
    absolute path on the guest but meaningless on the collection host, so the
    basename is also tried relative to the manifest directory.
    """
    from pathlib import PureWindowsPath

    raw = Path(str(manifest["pcap"]))
    basename = PureWindowsPath(str(manifest["pcap"])).name
    candidates: list[Path] = []
    if raw.is_absolute():
        candidates.append(raw)
    candidates.append(manifest_path.parent / raw)
    candidates.append(manifest_path.parent / basename)
    candidates.append(manifest_path.parent / raw.name)
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise ManifestError(f"capture not found, tried: {[str(c) for c in candidates]}")


def build_proc_metadata(manifest: dict[str, Any], manifest_path: Path) -> Optional[Path]:
    """Builds proc_metadata.json next to the capture when the guest exported images.csv."""
    declared = manifest.get("proc_metadata")
    if declared:
        candidate = Path(str(declared))
        if not candidate.is_absolute():
            candidate = manifest_path.parent / candidate
        if candidate.is_file():
            return candidate

    images = manifest_path.parent / "images.csv"
    if not images.is_file():
        return None
    rows: list[dict[str, str]] = []
    # images.csv is written by PowerShell as UTF-8 with a BOM; utf-8-sig keeps the
    # first header column readable as "Image" instead of "\ufeffImage".
    with open(images, newline="", encoding="utf-8-sig", errors="replace") as handle:
        rows = list(csv.DictReader(handle))
    if not rows:
        return None

    from proc_metadata import build_map

    target = manifest_path.parent / "proc_metadata.json"
    target.write_text(json.dumps(build_map(rows), indent=2, sort_keys=True), encoding="utf-8")
    return target


def extractor_argv(
    manifest: dict[str, Any],
    pcap: Path,
    db: Path,
    proc_metadata: Optional[Path],
    sysmon: Optional[Path],
    local_ips: str,
) -> list[str]:
    """Maps a validated manifest onto the offline extractor CLI."""
    label = int(manifest["label"])
    argv = [
        "--pcap", str(pcap),
        "--session-id", str(manifest["session_id"]),
        "--label", str(label),
        "--host-id", str(manifest["host_id"]),
        "--os-family", str(manifest["os_family"]),
        "--persona", str(manifest.get("persona") or ""),
        "--db", str(db),
        "--local-ips", local_ips,
        "--started-utc", str(manifest.get("started_utc") or ""),
        "--ended-utc", str(manifest.get("ended_utc") or ""),
        "--notes", "ingested from session.json",
    ]

    if proc_metadata is not None:
        argv += ["--proc-metadata", str(proc_metadata)]
    if sysmon is not None and sysmon.is_file():
        argv += ["--sysmon", str(sysmon)]

    if label == 1:
        c2 = manifest["c2"]
        argv += [
            "--family", str(c2["family"]),
            "--framework", str(c2["framework"]),
            "--framework-version", str(c2.get("framework_version") or ""),
            "--profile-name", str(c2.get("profile_name") or ""),
            "--configured-sleep", str(float(c2["sleep_base_s"])),
            "--transport", str(c2.get("transport") or ""),
            "--proc-name", str(c2.get("implant_path") or ""),
        ]
        jitter = c2.get("jitter_pct")
        if isinstance(jitter, (int, float)):
            argv += ["--configured-jitter", str(float(jitter))]
    else:
        argv += ["--family", "benign", "--framework", ""]

    return argv


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Ingest a collected session manifest into the burst store.")
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--local-ips", default="auto")
    parser.add_argument("--strict-sha", action="store_true", help="Fail when the capture hash does not match")
    parser.add_argument("--summary", type=Path, default=None)
    args = parser.parse_args(argv)

    if not args.manifest.is_file():
        print(f"manifest not found: {args.manifest}", file=sys.stderr)
        return 2

    try:
        # capture_win.ps1 writes the manifest with Set-Content -Encoding UTF8, which
        # prefixes a BOM on Windows PowerShell 5.1. json.loads rejects a BOM, so the
        # first real manifest from a guest would otherwise fail to parse.
        manifest = json.loads(args.manifest.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        print(f"manifest is not valid JSON: {exc}", file=sys.stderr)
        return 2
    if not isinstance(manifest, dict):
        print("manifest must be a JSON object", file=sys.stderr)
        return 2

    try:
        validate_manifest(manifest)
        pcap = resolve_pcap(manifest, args.manifest)
    except ManifestError as exc:
        print(f"invalid manifest: {exc}", file=sys.stderr)
        return 2

    digest = sha256_file(pcap)
    hash_ok = digest == str(manifest["pcap_sha256"]).lower()
    if not hash_ok and args.strict_sha:
        print(
            f"SHA-256 mismatch for {pcap}: manifest {manifest['pcap_sha256']} vs file {digest}",
            file=sys.stderr,
        )
        return 4

    proc_metadata = build_proc_metadata(manifest, args.manifest)
    sysmon = manifest.get("sysmon_csv")
    sysmon_path: Optional[Path] = None
    if sysmon:
        # The guest records D:\session\sysmon.csv. On the collection host that is
        # not an absolute path, so resolve the basename next to the manifest.
        from pathlib import PureWindowsPath

        sysmon_name = PureWindowsPath(str(sysmon)).name
        for candidate in (Path(str(sysmon)), args.manifest.parent / str(sysmon), args.manifest.parent / sysmon_name):
            if candidate.is_file():
                sysmon_path = candidate
                break
        if sysmon_path is None:
            print(f"warning: sysmon csv not found for {sysmon}, process attribution disabled", file=sys.stderr)

    from burst_extract import main as extract_main

    code = extract_main(extractor_argv(manifest, pcap, args.db, proc_metadata, sysmon_path, args.local_ips))
    if code != 0:
        print(f"extractor failed with exit code {code}", file=sys.stderr)
        return 3

    record = {
        "session_id": manifest["session_id"],
        "label": manifest["label"],
        "host_id": manifest["host_id"],
        "os_family": manifest["os_family"],
        "pcap": str(pcap),
        "pcap_sha256": digest,
        "hash_verified": hash_ok,
        "proc_metadata": str(proc_metadata) if proc_metadata else None,
        "sysmon": str(sysmon_path) if sysmon_path else None,
        "source_manifest": str(args.manifest),
    }
    if args.summary:
        args.summary.parent.mkdir(parents=True, exist_ok=True)
        args.summary.write_text(json.dumps(record, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps(record, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
