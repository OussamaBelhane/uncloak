"""
Window derivation for the Uncloak dataset.

Turns the burst store into Feature Schema v1 windows with explicit, auditable
segmentation and honest sample accounting.

Three rules make this different from the legacy corpus builder:

1. **Gap segmentation.** A window never spans a ``gap_before`` larger than
   ``--max-gap``. The 86 403 second inter-arrival values and the 1 498 minute
   windows in the old dataset came from ignoring this boundary.
2. **Stride accounting.** Overlapping windows are reported both as rows and as
   *effective independent windows* (EIW), computed from the number of distinct
   bursts a segment actually contains. Row counts alone are never trusted.
3. **Coverage, not just rows.** Benign host-days are computed from the merged
   active intervals of each host, so the false-positive denominator is real.

Usage:

    python dataset/extract/windowing.py \
        --db dataset/work/bursts.db \
        --out dataset/work/windows.csv \
        --n-bursts 15 --stride 5 --max-gap 3600
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "dataset"))

from common import FEATURE_NAMES_V1, ensure_src_on_path  # noqa: E402

ensure_src_on_path()

from uncloak.capture.stats import compute_burst_stats  # noqa: E402

LOGGER = logging.getLogger("uncloak.dataset.windowing")

WINDOW_COLUMNS: tuple[str, ...] = (
    "window_id",
    "session_id",
    "flow_key",
    "group_by",
    "label",
    "host_id",
    "os_family",
    "persona",
    "family",
    "framework",
    "window_start",
    "window_end",
    "window_span",
    "span_per_burst",
    "n_bursts",
    *FEATURE_NAMES_V1[1:],
    "proc_known",
    "proc_name",
    "remote_ip",
    "remote_port",
    "sni",
)

SESSION_COLUMNS: tuple[str, ...] = (
    "session_id",
    "label",
    "host_id",
    "os_family",
    "persona",
    "family",
    "framework",
    "framework_version",
    "profile_name",
    "configured_sleep_s",
    "configured_jitter_pct",
    "transport",
    "proc_name",
    "proc_path",
    "source_pcap",
    "pcap_sha256",
    "notes",
)


@dataclass
class BurstRow:
    ts_start: float
    ts_end: float
    bytes_out: int
    bytes_in: int
    packets: int
    local_ports: str
    gap_before: float
    sni: str
    dns_prior: int
    raw_ip_flag: int
    proc_known: int
    proc_name: str
    proc_signed: int
    proc_path_class: int


def parse_flow_key(flow_key: str) -> tuple[str, int]:
    """Splits ``local->remote:port`` into ``(remote_ip, remote_port)``."""
    try:
        _, rhs = flow_key.split("->", 1)
        host, port = rhs.rsplit(":", 1)
        return host, int(port)
    except (ValueError, IndexError):
        return "", 0


def segment_bursts(bursts: list[BurstRow], max_gap: float) -> list[list[BurstRow]]:
    """Splits a flow's bursts into segments that never span a gap above ``max_gap``."""
    segments: list[list[BurstRow]] = []
    current: list[BurstRow] = []
    for burst in bursts:
        if current and burst.gap_before > max_gap:
            segments.append(current)
            current = []
        current.append(burst)
    if current:
        segments.append(current)
    return segments


def build_window(bursts: list[BurstRow], n_bursts: int) -> Optional[dict[str, Any]]:
    """Computes the Feature Schema v1 record for exactly ``n_bursts`` consecutive bursts."""
    iat: list[float] = []
    sizes_out: list[float] = []
    sizes_in: list[float] = []
    ports: set[str] = set()
    for index, burst in enumerate(bursts):
        sizes_out.append(float(burst.bytes_out))
        sizes_in.append(float(burst.bytes_in))
        ports.update(p for p in burst.local_ports.split() if p)
        if index > 0:
            delta = burst.ts_start - bursts[index - 1].ts_start
            if delta > 0:
                iat.append(delta)
    if not iat:
        return None

    stats = compute_burst_stats(iat, sizes_out, sizes_in)
    first, last = bursts[0], bursts[-1]
    span = max(0.0, last.ts_end - first.ts_start)
    return {
        "n_bursts": n_bursts,
        "iat_median": stats["iat_median"],
        "iat_mad_ratio": stats["iat_mad_ratio"],
        "iat_iqr_ratio": stats["iat_iqr_ratio"],
        "iat_bowley_skew": stats["iat_bowley_skew"],
        "size_out_median": stats["size_out_median"],
        "size_in_median": stats["size_in_median"],
        "size_mad_ratio": stats["size_mad_ratio"],
        "conn_per_burst": round(len(ports) / n_bursts, 3),
        "raw_ip_flag": int(first.raw_ip_flag),
        "proc_signed": int(first.proc_signed),
        "proc_path_class": int(first.proc_path_class),
        "window_start": first.ts_start,
        "window_end": last.ts_end,
        "window_span": round(span, 3),
        "span_per_burst": round(span / n_bursts, 3),
    }


def load_sessions(conn: Any) -> dict[str, dict[str, Any]]:
    conn.row_factory = None
    cursor = conn.execute(f"SELECT {', '.join(SESSION_COLUMNS)} FROM sessions")
    return {row[0]: dict(zip(SESSION_COLUMNS, row, strict=True)) for row in cursor.fetchall()}


def load_flows(conn: Any, session_id: str) -> Iterable[tuple[str, list[BurstRow], dict[str, Any]]]:
    """Yields ``(flow_key, ordered bursts, head metadata)`` for every flow of a session."""
    cursor = conn.execute(
        """
        SELECT flow_key, ts_start, ts_end, bytes_out, bytes_in, packets, local_ports,
               gap_before, COALESCE(sni, ''), dns_prior, raw_ip_flag, proc_known,
               COALESCE(proc_name, ''), proc_signed, proc_path_class
        FROM bursts
        WHERE session_id = ?
        ORDER BY flow_key, ts_start
        """,
        (session_id,),
    )
    current_key: Optional[str] = None
    rows: list[BurstRow] = []
    for row in cursor.fetchall():
        key = str(row[0])
        if key != current_key:
            if current_key is not None and rows:
                yield current_key, rows, {"proc_name": rows[0].proc_name}
            current_key = key
            rows = []
        rows.append(BurstRow(
            ts_start=float(row[1]),
            ts_end=float(row[2]),
            bytes_out=int(row[3]),
            bytes_in=int(row[4]),
            packets=int(row[5]),
            local_ports=str(row[6]),
            gap_before=float(row[7]),
            sni=str(row[8]),
            dns_prior=int(row[9]),
            raw_ip_flag=int(row[10]),
            proc_known=int(row[11]),
            proc_name=str(row[12]),
            proc_signed=int(row[13]),
            proc_path_class=int(row[14]),
        ))
    if current_key is not None and rows:
        yield current_key, rows, {"proc_name": rows[0].proc_name}


def load_bursts(conn: Any, session_id: str) -> list[tuple[str, BurstRow]]:
    """Loads every burst of a session once, tagged with its flow key."""
    cursor = conn.execute(
        """
        SELECT flow_key, ts_start, ts_end, bytes_out, bytes_in, packets, local_ports,
               gap_before, COALESCE(sni, ''), dns_prior, raw_ip_flag, proc_known,
               COALESCE(proc_name, ''), proc_signed, proc_path_class
        FROM bursts
        WHERE session_id = ?
        ORDER BY ts_start
        """,
        (session_id,),
    )
    out: list[tuple[str, BurstRow]] = []
    for row in cursor.fetchall():
        out.append((str(row[0]), BurstRow(
            ts_start=float(row[1]),
            ts_end=float(row[2]),
            bytes_out=int(row[3]),
            bytes_in=int(row[4]),
            packets=int(row[5]),
            local_ports=str(row[6]),
            gap_before=float(row[7]),
            sni=str(row[8]),
            dns_prior=int(row[9]),
            raw_ip_flag=int(row[10]),
            proc_known=int(row[11]),
            proc_name=str(row[12]),
            proc_signed=int(row[13]),
            proc_path_class=int(row[14]),
        )))
    return out


def group_bursts(items: list[tuple[str, BurstRow]], group_by: str) -> list[tuple[str, list[BurstRow]]]:
    """
    Groups a session's bursts into the sequences a detector would actually see.

    ``flow`` groups by 5-tuple. That is what a packet-level sensor sees, and it is
    blind to partitioning: an implant that reconnects for every check-in leaves one
    burst per flow, so no fifteen-burst window can ever exist, and an implant that
    rotates destinations splits its cadence across flows.

    ``process`` groups by the Sysmon-attributed image. That is what an EDR sees and
    what Uncloak itself observes on the endpoint: one process, all of its sockets.
    It is the only grouping under which reconnecting and rotating implants remain
    visible as a cadence at all.

    ``auto`` uses the process when Sysmon attribution resolved the burst and the
    flow otherwise, so an unattributed burst is never merged into a process that
    did not own it.

    Aggregating is not free: it merges unrelated sockets of the same image. For
    svchost that is real noise, which is exactly the hard benign case the detector
    has to survive.
    """
    if group_by not in ("flow", "process", "auto"):
        raise ValueError(f"unknown group_by: {group_by}")

    grouped: dict[str, list[BurstRow]] = {}
    for flow_key, burst in items:
        if group_by == "flow":
            key = flow_key
        else:
            attributed = burst.proc_known == 1 and burst.proc_name.strip() != ""
            if group_by == "process" or attributed:
                key = f"proc:{burst.proc_name.strip().lower()}" if attributed else f"flow:{flow_key}"
            else:
                key = f"flow:{flow_key}"
        grouped.setdefault(key, []).append(burst)

    result: list[tuple[str, list[BurstRow]]] = []
    for key, bursts in grouped.items():
        bursts.sort(key=lambda b: b.ts_start)
        # gap_before is stored per flow. Once bursts from several flows are merged
        # the only meaningful gap is the one measured inside the group.
        previous_end: Optional[float] = None
        for burst in bursts:
            burst.gap_before = 0.0 if previous_end is None else max(0.0, burst.ts_start - previous_end)
            previous_end = max(previous_end, burst.ts_end) if previous_end is not None else burst.ts_end
        result.append((key, bursts))
    result.sort(key=lambda item: item[1][0].ts_start)
    return result


def merge_intervals(intervals: list[tuple[float, float]]) -> float:
    """Returns the total length of the union of half-open intervals, in seconds."""
    if not intervals:
        return 0.0
    ordered = sorted(intervals)
    total = 0.0
    start, end = ordered[0]
    for nxt_start, nxt_end in ordered[1:]:
        if nxt_start <= end:
            end = max(end, nxt_end)
        else:
            total += end - start
            start, end = nxt_start, nxt_end
    total += end - start
    return max(0.0, total)


def derive(
    db_path: Path,
    out_csv: Path,
    n_bursts: int,
    stride: int,
    max_gap: float,
    min_bursts: int,
    group_by: str = "auto",
) -> dict[str, Any]:
    import sqlite3

    if stride <= 0:
        raise ValueError("stride must be positive")
    if n_bursts < 2:
        raise ValueError("n_bursts must be at least 2")
    if min_bursts > n_bursts:
        raise ValueError("min_bursts cannot exceed n_bursts")

    conn = sqlite3.connect(str(db_path))
    try:
        sessions = load_sessions(conn)
        host_intervals: dict[str, list[tuple[float, float]]] = {}
        rows_written = 0
        eiws: dict[int, float] = {0: 0.0, 1: 0.0}
        segments_total = 0
        segments_skipped = 0
        window_rejections: dict[str, int] = {}
        out_csv.parent.mkdir(parents=True, exist_ok=True)

        with open(out_csv, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=WINDOW_COLUMNS)
            writer.writeheader()
            rows_meta: list[dict[str, Any]] = []

            for session_id, meta in sessions.items():
                label = int(meta["label"])
                for group_key, bursts in group_bursts(load_bursts(conn, session_id), group_by):
                    remote_ip, remote_port = parse_flow_key(group_key)
                    for segment in segment_bursts(bursts, max_gap):
                        segments_total += 1
                        if len(segment) < min_bursts:
                            segments_skipped += 1
                            continue
                        produced = 0
                        start = 0
                        while start + n_bursts <= len(segment):
                            window = build_window(segment[start:start + n_bursts], n_bursts)
                            if window is None:
                                window_rejections["empty_iat"] = window_rejections.get("empty_iat", 0) + 1
                            elif window["span_per_burst"] > max_gap:
                                window_rejections["span_per_burst"] = window_rejections.get("span_per_burst", 0) + 1
                            else:
                                record = {
                                    "window_id": f"{session_id}:{group_key}:{int(window['window_start'] * 1000)}",
                                    "session_id": session_id,
                                    "flow_key": group_key,
                                    "group_by": group_by,
                                    "label": label,
                                    "host_id": meta["host_id"],
                                    "os_family": meta["os_family"] or "",
                                    "persona": meta["persona"] or "",
                                    "family": meta["family"] or "",
                                    "framework": meta["framework"] or "",
                                    "proc_known": int(segment[start].proc_known),
                                    "proc_name": segment[start].proc_name,
                                    "remote_ip": remote_ip,
                                    "remote_port": remote_port,
                                    "sni": segment[start].sni,
                                    **window,
                                }
                                rows_written += 1
                                produced += 1
                                rows_meta.append(record)
                                if rows_written % 20000 == 0:
                                    writer.writerows(rows_meta)
                                    rows_meta.clear()
                            start += stride

                        if produced:
                            # Distinct bursts actually observed by this segment.
                            distinct = n_bursts + (produced - 1) * stride
                            eiw = min(len(segment), distinct) / n_bursts
                            eiws[label] = eiws.get(label, 0.0) + eiw
                        if label == 0:
                            host = meta["host_id"]
                            host_intervals.setdefault(host, []).append(
                                (segment[0].ts_start, segment[-1].ts_end)
                            )
            if rows_meta:
                writer.writerows(rows_meta)

        host_seconds = {host: merge_intervals(intervals) for host, intervals in host_intervals.items()}
        report = {
            "db": str(db_path),
            "out_csv": str(out_csv),
            "sessions": len(sessions),
            "n_bursts": n_bursts,
            "stride": stride,
            "group_by": group_by,
            "max_gap_s": max_gap,
            "min_bursts": min_bursts,
            "rows": rows_written,
            "segments_total": segments_total,
            "segments_below_min_bursts": segments_skipped,
            "window_rejections": window_rejections,
            "effective_independent_windows": {
                str(k): round(v, 2) for k, v in sorted(eiws.items())
            },
            "benign_host_seconds": {k: round(v, 1) for k, v in sorted(host_seconds.items())},
            "benign_host_days": round(sum(host_seconds.values()) / 86400.0, 3),
        }
        return report
    finally:
        conn.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Derive Feature Schema v1 windows from the burst store.")
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path, help="Windows CSV output path")
    parser.add_argument("--n-bursts", type=int, default=15)
    parser.add_argument("--stride", type=int, default=5)
    parser.add_argument("--max-gap", type=float, default=3600.0, help="Largest gap a window may span, seconds")
    parser.add_argument("--min-bursts", type=int, default=0, help="Allow partial windows down to this size")
    parser.add_argument("--group-by", choices=("flow", "process", "auto"), default="auto",
                        help="Unit the detector observes: a 5-tuple flow, an attributed process, or auto")
    parser.add_argument("--report", type=Path, default=None, help="Write a JSON derivation report")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if not args.db.is_file():
        LOGGER.error("Burst store not found: %s", args.db)
        return 2
    min_bursts = args.min_bursts or args.n_bursts
    report = derive(args.db, args.out, args.n_bursts, args.stride, args.max_gap, min_bursts, args.group_by)
    print(json.dumps(report, indent=2, sort_keys=True))
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
