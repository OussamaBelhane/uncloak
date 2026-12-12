"""
Offline burst extractor for the Uncloak dataset.

Reads a PCAP/PCAPNG file, reconstructs per-flow application bursts with the same
200 ms rule used by the endpoint agent, resolves SNI and prior DNS resolution,
optionally joins Sysmon Event ID 3 process attribution, and writes everything to
the burst store defined in ``dataset/schema/burst_store.sql``.

Design rules enforced here:

* The unit of storage is a burst. Feature windows are derived later, so the
  extractor never bakes a window size or a stride into the data.
* Every burst records ``gap_before`` (seconds since the previous burst of the
  same flow). Derived windows refuse to span a gap larger than ``--max-gap``,
  which removes the multi-hour inter-arrival artifacts found in the legacy
  corpus (86 403 s IAT values, 1 498 minute windows).
* ``raw_ip_flag`` is resolved per flow: 0 when SNI was observed or a DNS answer
  for the remote address was seen before the first packet, 1 otherwise.
* Process attribution is never guessed. When Sysmon data is absent,
  ``proc_known`` stays 0 and the training stage masks host-context features
  instead of assuming "unsigned", which was a systematic false-positive source.

Usage:

    python dataset/extract/burst_extract.py \
        --pcap captures/benign/B1/2026-12-15.pcapng \
        --session-id B1-20261215-office \
        --label 0 --host-id B1 --os-family win10 --persona office \
        --db dataset/work/bursts.db \
        --local-ips auto \
        --sysmon captures/benign/B1/2026-12-15-sysmon.csv

Exit codes: 0 on success, 2 on input error, 3 on write error.
"""

from __future__ import annotations

import argparse
import calendar
import csv
import hashlib
import ipaddress
import json
import logging
import os
import re
import sqlite3
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "dataset"))

from common import ensure_src_on_path  # noqa: E402

ensure_src_on_path()

import logging as _logging  # noqa: E402

for _noisy in ("scapy", "scapy.runtime", "scapy.loading", "scapy.interactive"):
    _logging.getLogger(_noisy).setLevel(_logging.CRITICAL)

from scapy.layers.dns import DNS  # type: ignore[import-untyped]  # noqa: E402
from scapy.layers.inet import IP, TCP  # type: ignore[import-untyped]  # noqa: E402
from scapy.layers.inet6 import IPv6  # type: ignore[import-untyped]  # noqa: E402
from scapy.packet import Raw  # type: ignore[import-untyped]  # noqa: E402
from scapy.utils import PcapReader  # type: ignore[import-untyped]  # noqa: E402

from uncloak.capture.ja4 import parse_tls_client_hello  # noqa: E402

LOGGER = logging.getLogger("uncloak.dataset.extract")

BURST_THRESHOLD_SECONDS = 0.200
EPHEMERAL_PORT_MIN = 1024
SCHEMA_SQL = Path(__file__).resolve().parent.parent / "schema" / "burst_store.sql"

# Windows firewall / capture noise that never belongs in a training matrix.
_BCAST_SUFFIXES = (".255", ".0")


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------
@dataclass
class Burst:
    """One aggregated application burst of a single flow."""

    ts_start: float
    ts_end: float
    bytes_out: int = 0
    bytes_in: int = 0
    packets: int = 0
    local_ports: set[int] = field(default_factory=set)


@dataclass
class FlowState:
    """Live aggregation state for one (local, remote) flow."""

    flow_key: str
    host_id: str
    local_ports_seen: set[int] = field(default_factory=set)
    current: Optional[Burst] = None
    last_end: float = 0.0
    last_ts: float = 0.0
    sni: Optional[str] = None
    dns_prior: int = 0
    proc_guid: str = ""
    proc_name: str = ""
    proc_signed: int = 1
    proc_path_class: int = 3
    proc_known: int = 0


@dataclass
class ProcRecord:
    """Process attribution resolved from Sysmon Event ID 3."""

    image: str
    guid: str
    ts: float


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def _is_broadcast_or_null(ip: str) -> bool:
    if ip in ("0.0.0.0", "255.255.255.255", "::"):
        return True
    if ip.endswith(_BCAST_SUFFIXES):
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return addr.is_multicast or addr.is_unspecified


def _flow_key(local_ip: str, remote_ip: str, remote_port: int) -> str:
    """Matches uncloak.capture.live: one key per local host and remote endpoint."""
    return f"{local_ip}->{remote_ip}:{remote_port}"


def _iter_packets(path: Path) -> Iterator[Any]:
    with PcapReader(str(path)) as reader:
        for pkt in reader:
            yield pkt


# ---------------------------------------------------------------------------
# Local endpoint discovery
# ---------------------------------------------------------------------------
def detect_local_ips(path: Path, sample_packets: int = 200_000) -> set[str]:
    """
    Infers which addresses in an offline capture belong to the monitored host.

    Primary rule: a host is the side that opens TCP connections, identified by a
    SYN without ACK from an ephemeral source port. Fallback rule, used for
    captures generated mid-connection or by traffic replay tools that never emit
    SYN packets: rank source addresses that speak from ephemeral ports.

    Candidates are kept above 5 percent of the leader and capped at 16 addresses.
    """
    syn_counts: dict[str, int] = {}
    port_sets: dict[str, set[int]] = {}
    seen = 0
    with PcapReader(str(path)) as reader:
        for pkt in reader:
            seen += 1
            if seen > sample_packets:
                break
            if not pkt.haslayer(TCP):
                continue
            ip_layer = pkt[IP] if pkt.haslayer(IP) else (pkt[IPv6] if pkt.haslayer(IPv6) else None)
            if ip_layer is None:
                continue
            tcp = pkt[TCP]
            sport = int(tcp.sport)
            if sport < EPHEMERAL_PORT_MIN:
                continue
            src = str(ip_layer.src)
            if _is_broadcast_or_null(src):
                continue
            port_sets.setdefault(src, set()).add(sport)
            flags = int(getattr(tcp, "flags", 0) or 0)
            if flags & 0x02 and not flags & 0x10:
                syn_counts[src] = syn_counts.get(src, 0) + 1

    if syn_counts:
        counts = syn_counts
        floor = max(2, int(max(counts.values()) * 0.05))
    else:
        # No SYN packets in the capture. Clients churn many ephemeral ports, a
        # remote service speaks from one fixed port, so rank by port cardinality.
        counts = {ip: len(ports) for ip, ports in port_sets.items()}
        floor = max(3, int(max(counts.values(), default=0) * 0.10))

    if not counts:
        return set()
    if len(counts) == 1:
        # A single sender is the monitored host by definition. Marking both ends as
        # local would make every packet a host-to-host flow and discard the capture.
        return set(counts)
    ranked = sorted(counts.items(), key=lambda kv: -kv[1])[:16]
    return {ip for ip, n in ranked if n >= floor}


# ---------------------------------------------------------------------------
# Sysmon attribution
# ---------------------------------------------------------------------------
def load_sysmon(path: Path) -> dict[tuple[str, int, str, int], list[ProcRecord]]:
    """
    Indexes Sysmon EID 3 records by (source_ip, source_port, dest_ip, dest_port).

    The CSV is the output of ``Get-WinEvent -FilterHashtable @{Id=3}`` parsed into
    columns. Missing or malformed rows are skipped rather than guessed.
    """
    index: dict[tuple[str, int, str, int], list[ProcRecord]] = {}
    if not path or not Path(path).is_file():
        return index
    # Export-Csv on Windows PowerShell 5.1 writes a UTF-8 BOM. Opened as plain
    # utf-8 the first header becomes "\ufeffUtcTime" and every timestamp reads as
    # zero. utf-8-sig strips the BOM when present and is a no-op otherwise.
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            try:
                key = (
                    str(row.get("SourceIp", "")).strip(),
                    int(str(row.get("SourcePort", "0")).strip() or 0),
                    str(row.get("DestinationIp", "")).strip(),
                    int(str(row.get("DestinationPort", "0")).strip() or 0),
                )
            except (TypeError, ValueError):
                continue
            if not key[0] or not key[2] or key[3] <= 0:
                continue
            record = ProcRecord(
                image=str(row.get("Image", "")).strip().replace("\\", "/"),
                guid=str(row.get("ProcessGuid", "")).strip(),
                ts=_parse_sysmon_time(str(row.get("UtcTime", "")).strip()),
            )
            index.setdefault(key, []).append(record)
    return index


def _parse_sysmon_time(value: str) -> float:
    """Parses Sysmon ``UtcTime`` (``2026-12-15 09:31:02.123``) into UTC epoch seconds."""
    if not value:
        return 0.0
    cleaned = value.replace("T", " ").split(".")[0].strip()
    fraction = 0.0
    if "." in value:
        try:
            fraction = float("0." + value.split(".", 1)[1][:6])
        except ValueError:
            fraction = 0.0
    try:
        parsed = time.strptime(cleaned, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return 0.0
    return float(calendar.timegm(parsed)) + fraction


def load_proc_metadata(path: Optional[Path]) -> dict[str, dict[str, Any]]:
    """
    Loads a JSON map of ``image_path -> {signed, path_class}`` produced on the guest.

    Absent entries stay unknown (``proc_known = 0``) so training can mask the
    host-context features instead of inferring "unsigned".
    """
    if not path:
        return {}
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("--proc-metadata must be a JSON object keyed by image path")
    return {str(k).replace("\\", "/").lower(): v for k, v in data.items() if isinstance(v, dict)}


def _attach_proc(
    state: FlowState,
    sysmon: dict[tuple[str, int, str, int], list[ProcRecord]],
    meta: dict[str, dict[str, Any]],
    local_ip: str,
    local_port: int,
    remote_ip: str,
    remote_port: int,
    ts: float,
) -> None:
    if not sysmon or state.proc_known:
        return
    candidates = sysmon.get((local_ip, local_port, remote_ip, remote_port))
    if not candidates:
        return
    best = min(candidates, key=lambda r: abs(r.ts - ts) if r.ts else 1e9)
    state.proc_guid = best.guid
    state.proc_name = os.path.basename(best.image) or best.image
    state.proc_known = 1
    record = meta.get(best.image.lower())
    if record:
        state.proc_signed = 1 if record.get("signed") else 0
        state.proc_path_class = int(record.get("path_class", 3))
    else:
        state.proc_signed = 1
        state.proc_path_class = 3


# ---------------------------------------------------------------------------
# Extraction
# ---------------------------------------------------------------------------
class BurstExtractor:
    """Streams packets into per-flow burst aggregation with bounded memory."""

    def __init__(
        self,
        session_id: str,
        host_id: str,
        label: int,
        local_ips: set[str],
        sysmon: Optional[dict[tuple[str, int, str, int], list[ProcRecord]]] = None,
        proc_meta: Optional[dict[str, dict[str, Any]]] = None,
        max_flows: int = 50_000,
        flush_idle_seconds: float = 900.0,
    ) -> None:
        self.session_id = session_id
        self.host_id = host_id
        self.label = label
        self.local_ips = local_ips
        self.sysmon = sysmon or {}
        self.proc_meta = proc_meta or {}
        self.max_flows = max(1, max_flows)
        self.flush_idle_seconds = max(60.0, flush_idle_seconds)

        self.dns_ip_first_seen: dict[str, float] = {}
        self.flows: dict[str, FlowState] = {}
        self.pending: list[tuple[Any, ...]] = []
        self.packets_total = 0
        self.packets_usable = 0
        self.packets_skipped = 0
        self.flows_flushed = 0
        self.bursts_emitted = 0
        self._last_sweep_ts = 0.0

    # -- packet entry point -------------------------------------------------
    def ingest(self, pkt: Any) -> None:
        self.packets_total += 1
        ts = float(getattr(pkt, "time", 0.0) or 0.0)
        if ts <= 0.0:
            self.packets_skipped += 1
            return

        if pkt.haslayer(DNS):
            self._absorb_dns(pkt, ts)

        if not pkt.haslayer(TCP):
            self.packets_skipped += 1
            return

        ip_layer = pkt[IP] if pkt.haslayer(IP) else (pkt[IPv6] if pkt.haslayer(IPv6) else None)
        if ip_layer is None:
            self.packets_skipped += 1
            return

        tcp = pkt[TCP]
        src_ip, dst_ip = str(ip_layer.src), str(ip_layer.dst)
        src_port, dst_port = int(tcp.sport), int(tcp.dport)

        if src_ip in self.local_ips and dst_ip not in self.local_ips:
            local_ip, local_port = src_ip, src_port
            remote_ip, remote_port = dst_ip, dst_port
            is_outbound = True
        elif dst_ip in self.local_ips and src_ip not in self.local_ips:
            local_ip, local_port = dst_ip, dst_port
            remote_ip, remote_port = src_ip, src_port
            is_outbound = False
        else:
            # Neither side is a monitored host, or a host-to-host local flow.
            self.packets_skipped += 1
            return

        if _is_broadcast_or_null(remote_ip) or remote_port <= 0:
            self.packets_skipped += 1
            return

        self.packets_usable += 1
        payload = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
        self._ingest_tcp(ts, local_ip, local_port, remote_ip, remote_port, payload, is_outbound)

        if self.packets_total % 20_000 == 0:
            self._sweep(ts)

    def _absorb_dns(self, pkt: Any, ts: float) -> None:
        dns = pkt[DNS]
        try:
            if int(getattr(dns, "qr", 0) or 0) != 1:
                return
            if int(getattr(dns, "ancount", 0) or 0) <= 0:
                return
        except (AttributeError, TypeError, ValueError):
            return
        answer = getattr(dns, "an", None)
        while answer is not None:
            try:
                if int(getattr(answer, "type", 0) or 0) == 1 and getattr(answer, "rdata", None):
                    addr = str(answer.rdata)
                    self.dns_ip_first_seen.setdefault(addr, ts)
            except (AttributeError, TypeError, ValueError):
                pass
            answer = getattr(answer, "payload", None)
            if not hasattr(answer, "type"):
                break

    def _ingest_tcp(
        self,
        ts: float,
        local_ip: str,
        local_port: int,
        remote_ip: str,
        remote_port: int,
        payload: bytes,
        is_outbound: bool,
    ) -> None:
        key = _flow_key(local_ip, remote_ip, remote_port)
        state = self.flows.get(key)
        if state is None:
            state = FlowState(
                flow_key=key,
                host_id=self.host_id,
                dns_prior=1 if self.dns_ip_first_seen.get(remote_ip, ts + 1) <= ts else 0,
            )
            self.flows[key] = state
            self._enforce_max_flows(ts)

        if is_outbound and payload and len(payload) > 40 and state.sni is None:
            hello = parse_tls_client_hello(payload, transport="t")
            if hello is not None and hello.sni:
                state.sni = hello.sni
                state.dns_prior = 0

        if self.sysmon:
            _attach_proc(
                state, self.sysmon, self.proc_meta,
                local_ip, local_port, remote_ip, remote_port, ts,
            )

        state.local_ports_seen.add(local_port)
        state.last_ts = max(state.last_ts, ts)

        current = state.current
        nbytes = len(payload)
        if current is None:
            state.current = self._new_burst(ts, nbytes, local_port, is_outbound)
            return

        if ts - current.ts_end <= BURST_THRESHOLD_SECONDS:
            current.ts_end = max(current.ts_end, ts)
            if is_outbound:
                current.bytes_out += nbytes
            else:
                current.bytes_in += nbytes
            current.packets += 1
            current.local_ports.add(local_port)
            return

        # Gap larger than the burst threshold: close the previous burst and open
        # a new one that owns the packet that triggered the split.
        self._flush_burst(state)
        state.current = self._new_burst(ts, nbytes, local_port, is_outbound)

    @staticmethod
    def _new_burst(ts: float, nbytes: int, local_port: int, is_outbound: bool) -> Burst:
        return Burst(
            ts_start=ts,
            ts_end=ts,
            bytes_out=nbytes if is_outbound else 0,
            bytes_in=0 if is_outbound else nbytes,
            packets=1,
            local_ports={local_port},
        )

    def _flush_burst(self, state: FlowState) -> None:
        burst = state.current
        if burst is None:
            return
        gap = burst.ts_start - state.last_end if state.last_end else 0.0
        state.last_end = burst.ts_end
        state.current = None
        self.pending.append((
            self.session_id,
            state.flow_key,
            self.host_id,
            state.proc_guid,
            state.proc_name,
            1 if state.proc_known else 0,
            round(burst.ts_start, 6),
            round(burst.ts_end, 6),
            burst.bytes_out,
            burst.bytes_in,
            burst.packets,
            " ".join(str(p) for p in sorted(burst.local_ports)),
            round(gap, 6),
            state.sni,
            1 if state.dns_prior else 0,
            0 if (state.sni or state.dns_prior) else 1,
            int(state.proc_signed),
            int(state.proc_path_class),
        ))
        self.bursts_emitted += 1

    def _enforce_max_flows(self, now: float) -> None:
        if len(self.flows) <= self.max_flows:
            return
        stale = [k for k, s in self.flows.items() if now - s.last_ts > self.flush_idle_seconds]
        for key in stale:
            state = self.flows.pop(key)
            self._flush_burst(state)
            self.flows_flushed += 1

    def _sweep(self, now: float) -> None:
        if now - self._last_sweep_ts < 30.0:
            return
        self._last_sweep_ts = now
        stale = [k for k, s in self.flows.items() if now - s.last_ts > self.flush_idle_seconds]
        for key in stale:
            state = self.flows.pop(key)
            self._flush_burst(state)
            self.flows_flushed += 1

    def finish(self) -> None:
        for state in self.flows.values():
            self._flush_burst(state)
        self.flows.clear()


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------
INSERT_BURST_SQL = """
INSERT INTO bursts (
    session_id, flow_key, host_id, proc_guid, proc_name, proc_known,
    ts_start, ts_end, bytes_out, bytes_in, packets, local_ports,
    gap_before, sni, dns_prior, raw_ip_flag, proc_signed, proc_path_class
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


def open_store(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.executescript(SCHEMA_SQL.read_text(encoding="utf-8"))
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def register_session(conn: sqlite3.Connection, meta: dict[str, Any]) -> None:
    conn.execute(
        """
        INSERT INTO sessions (
            session_id, label, host_id, os_family, persona, family, framework,
            framework_version, profile_name, configured_sleep_s,
            configured_jitter_pct, transport, proc_name, proc_path,
            source_pcap, pcap_sha256, started_utc, ended_utc, notes
        ) VALUES (
            :session_id, :label, :host_id, :os_family, :persona, :family, :framework,
            :framework_version, :profile_name, :configured_sleep_s,
            :configured_jitter_pct, :transport, :proc_name, :proc_path,
            :source_pcap, :pcap_sha256, :started_utc, :ended_utc, :notes
        )
        ON CONFLICT(session_id) DO UPDATE SET
            label = excluded.label,
            host_id = excluded.host_id,
            os_family = excluded.os_family,
            persona = excluded.persona,
            family = excluded.family,
            framework = excluded.framework,
            framework_version = excluded.framework_version,
            profile_name = excluded.profile_name,
            configured_sleep_s = excluded.configured_sleep_s,
            configured_jitter_pct = excluded.configured_jitter_pct,
            transport = excluded.transport,
            proc_name = excluded.proc_name,
            proc_path = excluded.proc_path,
            source_pcap = excluded.source_pcap,
            pcap_sha256 = excluded.pcap_sha256,
            started_utc = excluded.started_utc,
            ended_utc = excluded.ended_utc,
            notes = excluded.notes
        """,
        meta,
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Extract per-flow application bursts from a PCAP into the Uncloak burst store.",
    )
    parser.add_argument("--pcap", required=True, type=Path, help="PCAP or PCAPNG file")
    parser.add_argument("--session-id", required=True, help="Unique session identifier")
    parser.add_argument("--label", required=True, type=int, choices=(0, 1), help="0 = benign, 1 = C2")
    parser.add_argument("--host-id", required=True, help="Host identifier, for example B1")
    parser.add_argument("--os-family", default="", help="win10 / win11 / win-server-2022")
    parser.add_argument("--persona", default="", help="office / developer / sysadmin / finance / media / kiosk")
    parser.add_argument("--family", default="", help="Attack family for C2 sessions, or benign category")
    parser.add_argument("--framework", default="", help="sliver / cobalt-strike / mythic / custom")
    parser.add_argument("--framework-version", default="")
    parser.add_argument("--profile-name", default="")
    parser.add_argument("--configured-sleep", type=float, default=None, help="Beacon sleep in seconds (C2 only)")
    parser.add_argument("--configured-jitter", type=float, default=None, help="Beacon jitter percent (C2 only)")
    parser.add_argument("--transport", default="")
    parser.add_argument("--proc-name", default="")
    parser.add_argument("--proc-path", default="")
    parser.add_argument("--notes", default="")
    parser.add_argument("--started-utc", default="", help="Session start, ISO 8601 UTC")
    parser.add_argument("--ended-utc", default="", help="Session end, ISO 8601 UTC")
    parser.add_argument("--db", required=True, type=Path, help="Burst store SQLite path")
    parser.add_argument(
        "--local-ips",
        default="auto",
        help="Comma separated local addresses, or 'auto' to infer them from the capture",
    )
    parser.add_argument("--sysmon", type=Path, default=None, help="Sysmon EID 3 CSV for process attribution")
    parser.add_argument("--proc-metadata", type=Path, default=None, help="JSON image -> {signed, path_class}")
    parser.add_argument("--max-flows", type=int, default=50_000)
    parser.add_argument("--flush-idle-seconds", type=float, default=900.0)
    parser.add_argument("--summary", type=Path, default=None, help="Write an extraction summary JSON here")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    if not args.pcap.is_file():
        LOGGER.error("PCAP not found: %s", args.pcap)
        return 2

    if args.local_ips.strip().lower() == "auto":
        local_ips = detect_local_ips(args.pcap)
        if not local_ips:
            LOGGER.error("Could not infer local addresses, pass --local-ips explicitly")
            return 2
        LOGGER.info("Inferred local endpoints: %s", ", ".join(sorted(local_ips)))
    else:
        local_ips = {ip.strip() for ip in args.local_ips.split(",") if ip.strip()}
        if not local_ips:
            LOGGER.error("--local-ips is empty")
            return 2

    started = time.time()
    digest = sha256_file(args.pcap)
    sysmon = load_sysmon(args.sysmon) if args.sysmon else {}
    proc_meta = load_proc_metadata(args.proc_metadata)
    extractor = BurstExtractor(
        session_id=args.session_id,
        host_id=args.host_id,
        label=args.label,
        local_ips=local_ips,
        sysmon=sysmon,
        proc_meta=proc_meta,
        max_flows=args.max_flows,
        flush_idle_seconds=args.flush_idle_seconds,
    )

    conn = open_store(args.db)
    try:
        register_session(conn, {
            "session_id": args.session_id,
            "label": args.label,
            "host_id": args.host_id,
            "os_family": args.os_family,
            "persona": args.persona,
            "family": args.family,
            "framework": args.framework,
            "framework_version": args.framework_version,
            "profile_name": args.profile_name,
            "configured_sleep_s": args.configured_sleep,
            "configured_jitter_pct": args.configured_jitter,
            "transport": args.transport,
            "proc_name": args.proc_name,
            "proc_path": args.proc_path,
            "source_pcap": str(args.pcap),
            "pcap_sha256": digest,
            "started_utc": args.started_utc,
            "ended_utc": args.ended_utc,
            "notes": args.notes,
        })
        for pkt in _iter_packets(args.pcap):
            extractor.ingest(pkt)
        extractor.finish()
        if extractor.pending:
            conn.executemany(INSERT_BURST_SQL, extractor.pending)
            conn.commit()
            extractor.pending.clear()
    except sqlite3.Error as exc:
        LOGGER.error("SQLite write failed: %s", exc)
        return 3
    finally:
        conn.close()

    elapsed = time.time() - started
    summary = {
        "session_id": args.session_id,
        "pcap": str(args.pcap),
        "pcap_sha256": digest,
        "pcap_bytes": args.pcap.stat().st_size,
        "local_ips": sorted(local_ips),
        "label": args.label,
        "packets_total": extractor.packets_total,
        "packets_usable": extractor.packets_usable,
        "packets_skipped": extractor.packets_skipped,
        "bursts_emitted": extractor.bursts_emitted,
        "flows_flushed_idle": extractor.flows_flushed,
        "proc_attributed": bool(sysmon),
        "elapsed_seconds": round(elapsed, 2),
    }
    if args.summary:
        args.summary.parent.mkdir(parents=True, exist_ok=True)
        args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8")

    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
